# App data fixtures

Read with root from f982678d (Android 16) on 2026-12-22.

- `chrome_omaha_prefs.xml`: `/data/data/com.android.chrome/shared_prefs/com.google.android.apps.chrome.omaha.xml`, unedited (int, long, boolean and string entries).
- `chrome_set_prefs.xml`: the XML header and `<map>` line of Chrome's `com.android.chrome_preferences.xml`, its lines 428-430 (a set with one string) and 794 (an empty set), and `</map>`.
