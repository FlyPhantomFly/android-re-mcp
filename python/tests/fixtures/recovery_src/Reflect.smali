.class public Lfixture/Reflect;
.super Ljava/lang/Object;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static load()Ljava/lang/Class;
    .registers 1
    const-string v0, "fixture.Hidden"
    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    return-object v0
.end method

.method public static sum(II)I
    .registers 3
    add-int v0, p0, p1
    return v0
.end method

.method public static twice(I)I
    .registers 2
    add-int v0, p0, p0
    return v0
.end method
