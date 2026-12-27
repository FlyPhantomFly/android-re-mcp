// Fixture for native_detect_imports: a library that imports what detection code leans on.
#include <dlfcn.h>
#include <sys/ptrace.h>
#include <sys/system_properties.h>
#include <unistd.h>

__attribute__((visibility("default"))) int detect_probe(void) {
  char value[PROP_VALUE_MAX];
  int hits = 0;
  if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) hits++;
  if (access("/system/xbin/su", F_OK) == 0) hits++;
  if (__system_property_get("ro.debuggable", value) > 0 && value[0] == '1') hits++;
  void *handle = dlopen("libfrida-gadget.so", RTLD_NOW);
  if (handle) hits++;
  return hits;
}
