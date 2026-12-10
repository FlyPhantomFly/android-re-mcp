import com.v7878.dex.*;
import com.v7878.dex.builder.*;
import com.v7878.dex.immutable.*;
import com.v7878.dex.immutable.bytecode.*;
import java.nio.file.*;
public class MilestoneFixture {
  public static void main(String[] a) throws Exception {
    DexVersion v = DexVersion.valueOf(a[1]);
    int flags = AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value();
    MethodId callee = MethodId.of(TypeId.of("Ltest/M;"), "m", ProtoId.of(TypeId.V));
    ClassDef cls = ClassBuilder.build(TypeId.of("Ltest/M;"), cb -> cb
        .withFlags(AccessFlag.PUBLIC).withSuperclass(TypeId.OBJECT)
        .withMethodBody("m", ProtoId.of(TypeId.V), flags, 0, CodeBuilder::return_void)
        .withMethodBody("s", ProtoId.of(TypeId.of("Ljava/lang/String;")), flags, 1,
            c -> c.raw(InstructionNv4c.of(Opcode.M_INVOKE_STATIC, 0, 0, 0, 0, 0, callee)).const_string(0, "hello").return_object(0)));
    WriteOptions wo = WriteOptions.defaultOptions().withDexVersion(v).withTargetApi(v.getMaxApi()).withTargetForArt(false).withOdexInstructions(true);
    try { Files.write(Path.of(a[0]), DexIO.write(wo, Dex.of(cls))); System.out.println("wrote legacy invoke as " + v); }
    catch (Exception e) { System.out.println("legacy invoke as " + v + " -> " + e); }
  }
}
