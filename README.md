# vanity-gen

Mine custom-prefixed **`.surface`** domains for [Surface](https://github.com/krondevs/surface).

`vanity-gen` generates ed25519 keypairs until the Surface name derived from the public key starts
with the prefix you choose, then saves each result as a ready-to-use identity folder.

```
id   = base32_lower( sha256(public_key)[:10] )   // 16 chars, alphabet a-z 2-7
name = id + ".surface"
```

Because the name is still derived from the key, the result is a real `.surface` address that any
Surface node accepts — there is no squatting and no protocol change. The only cost is CPU: the tool
"mines" keys until it finds a match.

## Build

Requires Go 1.24 or newer.

```bash
go build -o vanity-gen .
# cross-compile
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o vanity-gen.exe .
GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -o vanity-gen-arm64 .
```

## Usage

```bash
./vanity-gen -p blog                  # one domain, saved in ./
./vanity-gen -p blog -n 3 -o ./out    # three domains in ./out
./vanity-gen -p web -t 8              # use 8 CPU threads
```

| Flag | Default | Description |
| --- | --- | --- |
| `-p`, `--prefix` | *(required)* | Prefix to mine (base32 alphabet `a-z 2-7`) |
| `-o`, `--out` | `.` | Output base directory |
| `-n`, `--count` | `1` | Number of domains to generate |
| `-t`, `--threads` | number of CPUs | Worker threads |
| `-f`, `--force` | `false` | Overwrite an existing output folder |
| `-q`, `--quiet` | `false` | Less output |

Characters outside the base32 alphabet are mapped by default: `0→o`, `1→i`, `8→b`, `9→g`, and the
prefix is lower-cased (you are told when a substitution happens).

## Output

One folder per generated domain, named with the full `.surface` address:

```
./blogk7mqguyrtj.surface/
  hostname     "blogk7mqguyrtj.surface\n"
  secret.key   ed25519 private key, 64 raw bytes, mode 0600
  public.key   "ed25519:<hex>\n"
  info.txt     attempts, time, threads, prefix
```

The folder is directly usable as a Surface **`identity_dir`**:

```json
"hidden_services": [
  { "alias": "blog", "identity_dir": "/path/to/blogk7mqguyrtj.surface", "virtual_port": 80, "target": "127.0.0.1:5000" }
]
```

## Difficulty

The derived id is uniform over an alphabet of 32 symbols, so the expected number of attempts for a
`k`-character prefix is `32^k`. Time depends on your CPU and divides across threads.

| Prefix length | Expected attempts | Time (1 core, ~66k/s) | Time (6 cores, ~340k/s) |
| --- | --- | --- | --- |
| 1–2 | up to ~1K | instant | instant |
| 3 | ~32K | < 1 s | < 0.1 s |
| 4 | ~1M | ~16 s | ~3 s |
| 5 | ~33M | ~8.5 min | ~1.6 min |
| 6 | ~1G | ~4.5 h | ~50 min |

Long prefixes are best mined on a fast multi-core machine (or the VPS). It works on Termux too, just
slower.

Almost all the work is the ed25519 scalar multiplication needed to derive each candidate public key,
so the throughput is bounded by that operation. On CPUs with SMT, using more threads than physical
cores only helps a little: on a Ryzen 5 5600GT, 12 threads are about 20% faster than 6.

## Security

`vanity-gen` uses `crypto/rand` (buffered per worker) and consumes full-entropy ed25519 seeds. The
public key is derived with the constant-time edwards25519 implementation. Grinding only *selects*
among complete keys — it does not weaken the private key.

## License

MIT.
