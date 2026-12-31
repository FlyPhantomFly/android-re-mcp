# Root Detection Bypass Protocol

## L1: Hook Java file + package checks
```js
// Hook File.exists()
Java.use("java.io.File").exists.implementation = function() {
    var n = this.getAbsolutePath();
    if (n && (n.endsWith("/su") || n.indexOf("magisk") !== -1)) return false;
    return this.exists();
};
```

## L2: RootBeer library hook
```js
Java.use("com.scottyab.rootbeer.RootBeer").isRooted.implementation = function() { return false; };
```

## L3: Build properties spoof
```js
Java.use("android.os.Build").TAGS.value = "release-keys";
```

## L4: Native checks — hook libc stat/access
```js
Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("access"), {
    onEnter: function(args) {
        var p = args[0].readUtf8String();
        if (p && p.endsWith("/su")) args[0] = Memory.allocUtf8String("/dev/null");
    }
});
```

## L5: Root hiding
Add the target to Magisk's DenyList (with Shamiko) or the KernelSU/SUSFS hiding setup, and let the root manager hide it.

[STUCK] If all levels fail, check for native-only RASP check → use rasp-assess prompt.
