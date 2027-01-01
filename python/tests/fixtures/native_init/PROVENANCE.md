# native_init fixtures (GAP-6)

Built 2027-01-01 on the Parrot host by `build_initializers.sh` (two runs give byte-identical files) with Android NDK 29.0.14206865, clang 21.0.0 (`r563880c`): `-O2 -shared -fPIC -Wl,--build-id=none -Wl,-init=legacy_init -Wl,-fini=legacy_fini`.

- Source `initializers.c` sha256 `681b126c5f2f5d627de2d65e49e0712af998fcad710fdee6598ff121af17f372`: constructors `early_init` (priority 101) and `late_init`, destructor `fini_hook`, `legacy_init`/`legacy_fini` as DT_INIT/DT_FINI, `JNI_OnLoad`/`JNI_OnUnload`, an exported constant `fixture_tag` (in .rodata, before .text), and hand-placed `.init_array` entries: a pointer to the exported `legacy_init` (written with a symbol relocation), a `-1` sentinel, and with `-DMANY_ENTRIES` 100 more `late_init` slots.
- `libinit_arm64.so`: sha256 `eea85f62715ae469ca5ad1c2f73cabf4835e4aef052e380aeb8031c8fa7d9d14`
- `libinit_arm64_aps2.so`: sha256 `86844e974228818a5bb143ba530eae1996ea6a7646308d355d17e7335d1c4d20`
- `libinit_arm64_relr.so`: sha256 `2e22b7895db4c59389379f3ced939c423c4ae1ee65a174a05ce581a6a2cbd289`
- `libinit_armv7.so`: sha256 `06ff9c8a24bf170fb7c2da53badf9c9ee8b95ee47a750d081dbfda442a1e9d31`
- `libinit_arm64_stripped.so`: sha256 `ec7dab0715b8926d752c31bb91405b863f86bde0649bdea890e492348c586122`

Targets: `aarch64-linux-android24-clang` (plain RELA); the same with `-DMANY_ENTRIES -Wl,--pack-dyn-relocs=android` (APS2, DT_ANDROID_RELA); `aarch64-linux-android30-clang -DMANY_ENTRIES -Wl,--pack-dyn-relocs=relr` (RELR, written with the DT_ANDROID_RELR tags for this target); `armv7a-linux-androideabi24-clang -mthumb` (REL, Thumb code); and `llvm-strip --strip-all` of the first.

## What the real tools printed (the tests' expected values)

### libinit_arm64.so

```
$ llvm-readelf -dW libinit_arm64.so | grep -E 'INIT|FINI|REL'
  0x0000000000000007 (RELA)         0x4c0
  0x0000000000000008 (RELASZ)       168 (bytes)
  0x0000000000000009 (RELAENT)      24 (bytes)
  0x000000006ffffff9 (RELACOUNT)    6
  0x0000000000000017 (JMPREL)       0x568
  0x0000000000000002 (PLTRELSZ)     72 (bytes)
  0x0000000000000014 (PLTREL)       RELA
  0x0000000000000019 (INIT_ARRAY)   0x48b0
  0x000000000000001b (INIT_ARRAYSZ) 32 (bytes)
  0x000000000000001a (FINI_ARRAY)   0x4898
  0x000000000000001c (FINI_ARRAYSZ) 24 (bytes)
  0x000000000000000c (INIT)         0x7fc
  0x000000000000000d (FINI)         0x810
$ llvm-readelf -SW libinit_arm64.so | grep -E 'init_array|fini_array'
  [15] .fini_array       FINI_ARRAY      0000000000004898 000898 000018 00  WA  0   0  8
  [16] .init_array       INIT_ARRAY      00000000000048b0 0008b0 000020 00  WA  0   0  8
$ llvm-readelf -rW libinit_arm64.so | grep -v JUMP_SLOT | head -12
Relocation section '.rela.dyn' at offset 0x4c0 contains 7 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000004890  0000000000000403 R_AARCH64_RELATIVE                4890
0000000000004898  0000000000000403 R_AARCH64_RELATIVE                778
00000000000048a0  0000000000000403 R_AARCH64_RELATIVE                760
00000000000048a8  0000000000000403 R_AARCH64_RELATIVE                7e8
00000000000048b0  0000000000000403 R_AARCH64_RELATIVE                7c0
00000000000048c0  0000000000000403 R_AARCH64_RELATIVE                7d4
00000000000048b8  0000000400000101 R_AARCH64_ABS64        00000000000007fc legacy_init + 0
Relocation section '.rela.plt' at offset 0x568 contains 3 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
$ llvm-nm libinit_arm64.so (code symbols and fixture_tag)
0000000000000824 T JNI_OnLoad
0000000000000830 T JNI_OnUnload
0000000000000760 t __on_dlclose
0000000000000778 t __on_dlclose_late
00000000000007c0 t early_init
00000000000007e8 t fini_hook
00000000000005b0 R fixture_tag
00000000000007d4 t late_init
0000000000000810 T legacy_fini
00000000000007fc T legacy_init
(dynsym) 0000000000000824 T JNI_OnLoad
(dynsym) 0000000000000830 T JNI_OnUnload
(dynsym) 00000000000005b0 R fixture_tag
(dynsym) 0000000000000810 T legacy_fini
(dynsym) 00000000000007fc T legacy_init
```

### libinit_arm64_aps2.so

```
$ llvm-readelf -dW libinit_arm64_aps2.so | grep -E 'INIT|FINI|REL'
  0x0000000060000011 (ANDROID_RELA)   0x4c0
  0x0000000060000012 (ANDROID_RELASZ) 153 (bytes)
  0x0000000000000009 (RELAENT)        24 (bytes)
  0x0000000000000017 (JMPREL)         0x560
  0x0000000000000002 (PLTRELSZ)       72 (bytes)
  0x0000000000000014 (PLTREL)         RELA
  0x0000000000000019 (INIT_ARRAY)     0x48b0
  0x000000000000001b (INIT_ARRAYSZ)   832 (bytes)
  0x000000000000001a (FINI_ARRAY)     0x4898
  0x000000000000001c (FINI_ARRAYSZ)   24 (bytes)
  0x000000000000000c (INIT)           0x7f4
  0x000000000000000d (FINI)           0x808
$ llvm-readelf -SW libinit_arm64_aps2.so | grep -E 'init_array|fini_array'
  [15] .fini_array       FINI_ARRAY      0000000000004898 000898 000018 00  WA  0   0  8
  [16] .init_array       INIT_ARRAY      00000000000048b0 0008b0 000340 00  WA  0   0  8
$ llvm-readelf -rW libinit_arm64_aps2.so | grep -v JUMP_SLOT | head -12
Relocation section '.rela.dyn' at offset 0x4c0 contains 107 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
00000000000048c0  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048c8  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048d0  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048d8  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048e0  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048e8  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048f0  0000000000000403 R_AARCH64_RELATIVE                7cc
00000000000048f8  0000000000000403 R_AARCH64_RELATIVE                7cc
0000000000004900  0000000000000403 R_AARCH64_RELATIVE                7cc
0000000000004908  0000000000000403 R_AARCH64_RELATIVE                7cc
$ llvm-nm libinit_arm64_aps2.so (code symbols and fixture_tag)
000000000000081c T JNI_OnLoad
0000000000000828 T JNI_OnUnload
0000000000000758 t __on_dlclose
0000000000000770 t __on_dlclose_late
00000000000007b8 t early_init
00000000000007e0 t fini_hook
00000000000005a8 R fixture_tag
00000000000007cc t late_init
0000000000000808 T legacy_fini
00000000000007f4 T legacy_init
(dynsym) 000000000000081c T JNI_OnLoad
(dynsym) 0000000000000828 T JNI_OnUnload
(dynsym) 00000000000005a8 R fixture_tag
(dynsym) 0000000000000808 T legacy_fini
(dynsym) 00000000000007f4 T legacy_init
```

### libinit_arm64_relr.so

```
$ llvm-readelf -dW libinit_arm64_relr.so | grep -E 'INIT|FINI|REL'
  0x0000000000000007 (RELA)            0x4f8
  0x0000000000000008 (RELASZ)          24 (bytes)
  0x0000000000000009 (RELAENT)         24 (bytes)
  0x000000006fffe000 (ANDROID_RELR)    0x510
  0x000000006fffe001 (ANDROID_RELRSZ)  0x18
  0x000000006fffe003 (ANDROID_RELRENT) 0x8
  0x0000000000000017 (JMPREL)          0x528
  0x0000000000000002 (PLTRELSZ)        72 (bytes)
  0x0000000000000014 (PLTREL)          RELA
  0x0000000000000019 (INIT_ARRAY)      0x8870
  0x000000000000001b (INIT_ARRAYSZ)    832 (bytes)
  0x000000000000001a (FINI_ARRAY)      0x8858
  0x000000000000001c (FINI_ARRAYSZ)    24 (bytes)
  0x000000000000000c (INIT)            0x47bc
  0x000000000000000d (FINI)            0x47d0
$ llvm-readelf -SW libinit_arm64_relr.so | grep -E 'init_array|fini_array'
  [16] .fini_array       FINI_ARRAY      0000000000008858 000858 000018 00  WA  0   0  8
  [17] .init_array       INIT_ARRAY      0000000000008870 000870 000340 00  WA  0   0  8
$ llvm-readelf -rW libinit_arm64_relr.so | grep -v JUMP_SLOT | head -12
Relocation section '.rela.dyn' at offset 0x4f8 contains 1 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000008878  0000000400000101 R_AARCH64_ABS64        00000000000047bc legacy_init + 0
Relocation section '.relr.dyn' at offset 0x510 contains 106 entries:
Index: Entry            Address           Symbolic Address
0000:  0000000000008850 0000000000008850  __dso_handle
0001:  ffffffffffffffdf 0000000000008858  $d
                        0000000000008860  $d
                        0000000000008868  $d
                        0000000000008870  $d
                        0000000000008880  many
                        0000000000008888  many + 0x8
$ llvm-nm libinit_arm64_relr.so (code symbols and fixture_tag)
00000000000047e4 T JNI_OnLoad
00000000000047f0 T JNI_OnUnload
0000000000004720 t __on_dlclose
0000000000004738 t __on_dlclose_late
0000000000004780 t early_init
00000000000047a8 t fini_hook
0000000000000570 R fixture_tag
0000000000004794 t late_init
00000000000047d0 T legacy_fini
00000000000047bc T legacy_init
(dynsym) 00000000000047e4 T JNI_OnLoad
(dynsym) 00000000000047f0 T JNI_OnUnload
(dynsym) 0000000000000570 R fixture_tag
(dynsym) 00000000000047d0 T legacy_fini
(dynsym) 00000000000047bc T legacy_init
```

### libinit_armv7.so

```
$ llvm-readelf -dW libinit_armv7.so | grep -E 'INIT|FINI|REL'
  0x00000011 (REL)          0x388
  0x00000012 (RELSZ)        56 (bytes)
  0x00000013 (RELENT)       8 (bytes)
  0x6ffffffa (RELCOUNT)     6
  0x00000017 (JMPREL)       0x3f8
  0x00000002 (PLTRELSZ)     24 (bytes)
  0x00000014 (PLTREL)       REL
  0x00000019 (INIT_ARRAY)   0x15c0
  0x0000001b (INIT_ARRAYSZ) 16 (bytes)
  0x0000001a (FINI_ARRAY)   0x15b4
  0x0000001c (FINI_ARRAYSZ) 12 (bytes)
  0x0000000c (INIT)         0x50d
  0x0000000d (FINI)         0x525
$ llvm-readelf -SW libinit_armv7.so | grep -E 'init_array|fini_array'
  [14] .fini_array       FINI_ARRAY      000015b4 0005b4 00000c 00  WA  0   0  4
  [15] .init_array       INIT_ARRAY      000015c0 0005c0 000010 00  WA  0   0  4
$ llvm-readelf -rW libinit_armv7.so | grep -v JUMP_SLOT | head -12
Relocation section '.rel.dyn' at offset 0x388 contains 7 entries:
 Offset     Info    Type                Sym. Value  Symbol's Name
000015b0  00000017 R_ARM_RELATIVE                    
000015b4  00000017 R_ARM_RELATIVE                    
000015b8  00000017 R_ARM_RELATIVE                    
000015bc  00000017 R_ARM_RELATIVE                    
000015c0  00000017 R_ARM_RELATIVE                    
000015c8  00000017 R_ARM_RELATIVE                    
000015c4  00000402 R_ARM_ABS32            0000050d   legacy_init
Relocation section '.rel.plt' at offset 0x3f8 contains 3 entries:
 Offset     Info    Type                Sym. Value  Symbol's Name
$ llvm-nm libinit_armv7.so (code symbols and fixture_tag)
0000053c T JNI_OnLoad
00000548 T JNI_OnUnload
0000042c t __on_dlclose
00000454 t __on_dlclose_late
000004c4 t early_init
000004f4 t fini_hook
00000410 R fixture_tag
000004dc t late_init
00000524 T legacy_fini
0000050c T legacy_init
(dynsym) 0000053c T JNI_OnLoad
(dynsym) 00000548 T JNI_OnUnload
(dynsym) 00000410 R fixture_tag
(dynsym) 00000524 T legacy_fini
(dynsym) 0000050c T legacy_init
```

### libinit_arm64_stripped.so

```
$ llvm-readelf -dW libinit_arm64_stripped.so | grep -E 'INIT|FINI|REL'
  0x0000000000000007 (RELA)         0x4c0
  0x0000000000000008 (RELASZ)       168 (bytes)
  0x0000000000000009 (RELAENT)      24 (bytes)
  0x000000006ffffff9 (RELACOUNT)    6
  0x0000000000000017 (JMPREL)       0x568
  0x0000000000000002 (PLTRELSZ)     72 (bytes)
  0x0000000000000014 (PLTREL)       RELA
  0x0000000000000019 (INIT_ARRAY)   0x48b0
  0x000000000000001b (INIT_ARRAYSZ) 32 (bytes)
  0x000000000000001a (FINI_ARRAY)   0x4898
  0x000000000000001c (FINI_ARRAYSZ) 24 (bytes)
  0x000000000000000c (INIT)         0x7fc
  0x000000000000000d (FINI)         0x810
$ llvm-readelf -SW libinit_arm64_stripped.so | grep -E 'init_array|fini_array'
  [15] .fini_array       FINI_ARRAY      0000000000004898 000898 000018 00  WA  0   0  8
  [16] .init_array       INIT_ARRAY      00000000000048b0 0008b0 000020 00  WA  0   0  8
$ llvm-readelf -rW libinit_arm64_stripped.so | grep -v JUMP_SLOT | head -12
Relocation section '.rela.dyn' at offset 0x4c0 contains 7 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000004890  0000000000000403 R_AARCH64_RELATIVE                4890
0000000000004898  0000000000000403 R_AARCH64_RELATIVE                778
00000000000048a0  0000000000000403 R_AARCH64_RELATIVE                760
00000000000048a8  0000000000000403 R_AARCH64_RELATIVE                7e8
00000000000048b0  0000000000000403 R_AARCH64_RELATIVE                7c0
00000000000048c0  0000000000000403 R_AARCH64_RELATIVE                7d4
00000000000048b8  0000000400000101 R_AARCH64_ABS64        00000000000007fc legacy_init + 0
Relocation section '.rela.plt' at offset 0x568 contains 3 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
$ llvm-nm libinit_arm64_stripped.so (code symbols and fixture_tag)
(dynsym) 0000000000000824 T JNI_OnLoad
(dynsym) 0000000000000830 T JNI_OnUnload
(dynsym) 00000000000005b0 R fixture_tag
(dynsym) 0000000000000810 T legacy_fini
(dynsym) 00000000000007fc T legacy_init
```

llvm-nm prints ARM Thumb function addresses without bit 0 (`legacy_init` 0x50c); the dynamic section keeps it (DT_INIT 0x50d).
