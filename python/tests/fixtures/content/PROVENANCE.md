# content query captures

`adb shell content query ...` on f982678d (Android 16), 2026-12-22, unedited unless noted. `content` exits 0 in every case; the error captures (`noauth`, `badcol`, `denied`, `where_unsupported`) are what it wrote to stderr, captured with `2>&1` (stdout was empty).

- `ok_where.txt`: `--uri content://settings/system --projection name:value --where "name='screen_off_timeout'"`
- `nofilter_cols.txt`: the same without `--projection` (every column).
- `empty.txt`: a `--where` that matches nothing.
- `noauth.txt`: `--uri content://no.such.authority.xyz/items`
- `badcol.txt`: `--projection name:nosuchcol` on settings/system.
- `denied.txt`: `--uri content://com.android.chrome.FileProvider/images` (a provider that is not exported).
- `where_unsupported.txt`: `--where "name LIKE 'android_re_mcp_test_%'"` on settings/global, which the settings provider refuses with a multi-line message.
- `secure_rows.txt`: three lines (rows 10, 89 and 282) of `--uri content://settings/secure --projection name:value`: an empty value, a NULL and a value holding ", ".
- `value_with_name_eq.txt` and `value_with_newline.txt`: `--projection name:value --where "name='android_re_mcp_test_eq'"` (and `_nl`) on settings/global, read while two temporary settings existed (`settings put global android_re_mcp_test_eq 'mode=fast, retries=3'`, and `android_re_mcp_test_nl` with a newline); both were deleted straight after.
