// Writes a two-part DEX 041 container with the DexFile library inside dexfile-cli.jar:
//   java -cp dexfile-cli.jar Make041.java OUT.dex
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.smali.SmaliIO;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class Make041 {
    static Dex part(String cls, String url) {
        return Dex.of(List.of(SmaliIO.parseClass(
                ".class public L" + cls + ";\n.super Ljava/lang/Object;\n"
                + ".method public static url()Ljava/lang/String;\n    .registers 1\n"
                + "    const-string v0, \"" + url + "\"\n    return-object v0\n.end method\n"
                + ".method public static main([Ljava/lang/String;)V\n    .registers 3\n"
                + "    sget-object v0, Ljava/lang/System;->out:Ljava/io/PrintStream;\n"
                + "    invoke-static {}, L" + cls + ";->url()Ljava/lang/String;\n    move-result-object v1\n"
                + "    invoke-virtual {v0, v1}, Ljava/io/PrintStream;->println(Ljava/lang/String;)V\n"
                + "    return-void\n.end method\n")));
    }

    public static void main(String[] args) throws Exception {
        byte[] out = DexIO.writeDexContainer(
                WriteOptions.defaultOptions().withTargetApi(35).withDexVersion(DexVersion.DEX041),
                part("com/example/First", "https://first-part.example.com/a"),
                part("com/example/Second", "https://second-part.example.com/b"));
        Files.write(Path.of(args[0]), out);
    }
}
