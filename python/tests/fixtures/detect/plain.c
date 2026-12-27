// Fixture for native_detect_imports: a library with ordinary imports only.
#include <string.h>

__attribute__((visibility("default"))) unsigned long plain_len(const char *s) { return strlen(s); }
