# frida_server fixtures

Real adb output for `tests/test_frida_server.py` (GAP-25), captured 2026-12-31 with adb 1.0.41 (platform-tools 37.0.3-16887417) on the host.

Phone: f982678d, OnePlus CPH2487, Android 16 (BP2A.250605.015), SELinux Enforcing, KernelSU root (`su -c` gives uid 0, context `u:r:ksu:s0`), stealth frida-server 17.32.1 at `/data/local/tmp/msgsvc`.
Emulator: emulator-5554, AVD Pixel_x86_64_api36, `google/sdk_gphone64_x86_64/emu64xa:16/BE2A.250530.026.F3/13894323:userdebug/dev-keys`, adbd not rooted, AOSP `su` (refuses `-c`).

Each file keeps the stream the command wrote to (`.stdout` / `.stderr`; `.txt` is stdout).

| File | Command (`adb -s <serial> …`) | rc | sha256 |
| --- | --- | --- | --- |
| `get_serialno.stdout` | `get-serialno (phone)` | 0 | `b9be5cbf4c9c39909d11e44a3e0c7809584154e05cb7640466e4863f2173e061` |
| `shell_id.stdout` | `shell id (phone)` | 0 | `768c2a4106e61c6f714f1cbf00b1e231ae2294b479afd26a8d784f29ca379854` |
| `su_id.stdout` | `shell "su -c id" (phone)` | 0 | `08146872f22d77cb945a586f93eb698b487ac68f4440e31605f7f074385ab720` |
| `version.stdout` | `shell "su -c '/data/local/tmp/msgsvc --version'"` | 0 | `6f5b97c2ded168b75acf8d280ae936e38de31166bde612e0f1d377e0540c041b` |
| `missing_version.stderr` | `shell "su -c '/data/local/tmp/msgsvc_missing --version'"` | 127 | `a937dd2dfa40d81fec67d15dccce347f1567c3e46f582590340743209d372188` |
| `netstat_idle.txt` | `shell "su -c 'netstat -tlnp'", server stopped (trimmed, see below)` | 0 | `ed6425db210baa43319ecd81e2204beb50b58f88c9d8fde8b5953281491fe52e` |
| `start.stdout` | `shell "su -c '/data/local/tmp/msgsvc -l 127.0.0.1:31337 >/dev/null 2>&1 & echo $!'"` | 0 | `7442331ac2fe08800f79770fed8f3407a851870ba8cff2eca364b5feb8533402` |
| `netstat_running.txt` | `shell "su -c 'netstat -tlnp'", server running (trimmed)` | 0 | `b03882cd5cb09e2f3bd35b2f907856a2cf28f2985538038a28e27bb7ee216d7e` |
| `netstat_time_wait.txt` | `shell "su -c 'netstat -tlnp'" just after stop (trimmed; the TIME_WAIT row is kept)` | 0 | `2f887e03be4bf14c0ab11bde0c0b7d651531089604bffe164e85fe4788cf26f9` |
| `proc_net_tcp_running.txt` | `shell "cat /proc/net/tcp", server running (trimmed to state 0A rows)` | 0 | `9d835e414fcbddd9def3267f0cd93aaad3ffe788d42aa3bef4a160c4e9db8d1c` |
| `cmdline.bin` | `shell "su -c 'cat /proc/<pid>/cmdline'", server running (NUL-separated; pid 25754, a second start)` | 0 | `e326773dbef71c13413150ee948a9ca82cab043ddb48fe865d7022479a362a30` |
| `cmdline_gone.stderr` | `shell "su -c 'cat /proc/25323/cmdline'" after kill` | 1 | `5fab3a2406a63e6644409c286bfb17107a97e62aec1ceab5eb5af0282226faf1` |
| `kill_gone.stderr` | `shell "su -c 'kill 25323'" after it exited` | 1 | `9d7ab86010764f6dcad55704983e292d3a954882429120af437c0d36782925f9` |
| `forward_list_idle.txt` | `forward --list before start` | 0 | `8f7970a14b6da03c27c1acb5cf83ca98eb8817a5cb7b6e5ed98fbe5bcebceddf` |
| `forward_add.stdout` | `forward tcp:31337 tcp:31337` | 0 | `86a0c4f8d13f9617d4b7dbd87976fa11a69de64cf0ce47b13bd21ab7cf9f1aca` |
| `forward_list_added.txt` | `forward --list after the forward` | 0 | `7e9e6806b9ecfa406f1e2b7b4a851984f2868b81e6a4e7a17959f45e37a285a0` |
| `emu_get_serialno.stdout` | `get-serialno (emulator)` | 0 | `0115c661660f4cd9f62719a1c0f968c833c3295da9713cc8b6d915f739be272e` |
| `emu_shell_id.stdout` | `shell id (emulator)` | 0 | `768c2a4106e61c6f714f1cbf00b1e231ae2294b479afd26a8d784f29ca379854` |
| `emu_su_id.stderr` | `shell "su -c id" (emulator)` | 1 | `52498832d23332452a7129a8255c4946d5980bd955b7f6623e54d43b5334e36c` |
| `emu_proc_net_tcp.txt` | `shell "cat /proc/net/tcp /proc/net/tcp6" (emulator)` | 0 | `54878e638af2578c14430b67af27b788f1c3dd348c68e8486f285129add45298` |
| `emu_version.stderr` | `shell "/data/local/tmp/msgsvc --version" (emulator, no server pushed)` | 127 | `a2af05d592f2db0691a5e19ead0d03dd41eb5810b41fef56e7ccb906b526da88` |

Trimming, so the fixtures do not publish the phone's network state or the maintainer's own tooling:
- `netstat_*.txt` keep the two header lines and the `LISTEN` rows, minus the maintainer's `rebootd` (port 6969) and `eDBG` (port 19810) daemons; `netstat_time_wait.txt` also keeps the one `127.0.0.1:31337 … TIME_WAIT` row. Dropped: established connections (they carried the phone's public IPv6 address). Full captures sha256: idle `d109cc1e…9082`, running `09548d31…e80d`, after stop `387a306f…634a`.
- `proc_net_tcp_running.txt` keeps the header and the state `0A` (listen) rows. Full capture sha256 `e554b4d2…2b02b`.
- `cmdline.bin` comes from a second start (pid 25754) in the same session; the tests use it as pid 25323's cmdline, which held the same command line (`cmdline` capture of 25323, space-joined by `cat` through the terminal, read `/data/local/tmp/msgsvc -l 127.0.0.1:31337`).

Nothing else was edited. The full captures and the device state before and after are in the maintainer's local `reports/phase-1-2027-2026-12-31/gap-25/`.
