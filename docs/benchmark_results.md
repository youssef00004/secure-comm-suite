Machine: Intel64 Family 6 Model 186 Stepping 2, GenuineIntel | Windows 11 | Python 3.12.3

| Data size | AES-256-GCM encrypt | RSA-2048-OAEP encrypt (190-byte chunks) | SHA-256 | Hybrid RSA+AES encrypt |
|---|---|---|---|---|
| 1 KB | 0.035 ms | 0.4 ms (6 RSA ops) | 0.004 ms | 0.101 ms |
| 1 MB | 0.432 ms | 364.9 ms (5519 RSA ops) | 0.502 ms | 0.525 ms |
| 10 MB | 3.853 ms | 3752.6 ms (55189 RSA ops) | 5.002 ms | 4.192 ms |

| Single RSA-2048 operation | Time |
|---|---|
| OAEP unwrap (private key) | 0.59 ms |
| PSS sign 1 KB (private key) | 0.58 ms |
| Key pair generation | 36 ms |
