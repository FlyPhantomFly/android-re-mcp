// Fixture for native_svc_scan: direct-syscall stubs in the shapes the scan must tell apart.
// Built into libsvc_stubs.so by build.sh; every function is naked, so the bytes are exactly the
// instructions written here.
#include <stdint.h>

// movz x8, #172 ; svc #0  -> getpid
__attribute__((naked, visibility("default"))) long stub_getpid(void) {
  __asm__ volatile("mov x8, #172\n svc #0\n ret\n");
}

// movz w8, #56 with an unrelated instruction in between -> openat
__attribute__((naked, visibility("default"))) long stub_openat(void) {
  __asm__ volatile("mov w8, #56\n mov x3, #0\n svc #0\n ret\n");
}

// movz + movk: a two-instruction number the scan does not model -> ambiguous-write
__attribute__((naked, visibility("default"))) long stub_movk(void) {
  __asm__ volatile("mov w8, #1\n movk w8, #0x2345, lsl #16\n svc #0\n ret\n");
}

// number from a register -> ambiguous-write (x8 is written, value unknown)
__attribute__((naked, visibility("default"))) long stub_register(long nr) {
  __asm__ volatile("mov x8, x0\n svc #0\n ret\n");
}

// number loaded from the stack -> ambiguous-write
__attribute__((naked, visibility("default"))) long stub_load(void) {
  __asm__ volatile("ldr x8, [sp]\n svc #0\n ret\n");
}

// the number is set before a branch: the walk stops at the ret, so the second svc is unknown
__attribute__((naked, visibility("default"))) long stub_after_ret(void) {
  __asm__ volatile("mov x8, #93\n svc #0\n ret\n svc #0\n ret\n");
}

// movz with lsl #16 alone -> 0x10000, not a known syscall
__attribute__((naked, visibility("default"))) long stub_lsl16(void) {
  __asm__ volatile("mov x8, #0x10000\n svc #0\n ret\n");
}
