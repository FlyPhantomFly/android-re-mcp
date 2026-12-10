# Milestone dex fixtures

`dex009_legacy_invoke.dex` and `dex013_legacy_invoke.dex` hold one class, `test.M`, with two static methods: `m()` returns, and `s()` calls `m()` through the legacy `m-invoke-static` instruction, then returns the string `"hello"`. The legacy invoke is the point: it is what makes `patch` convert the code to the modern instruction set, and the milestone writers cannot hold that.

They were written on 2026-12-09 by `src/MilestoneFixture.java` against the then-current dexfile-cli jar (DexFile dev `5f12c35`):
`javac -cp dexfile-cli.jar MilestoneFixture.java && java -cp dexfile-cli.jar:. MilestoneFixture <out>.dex DEX009` (and `DEX013`). `dexfile-cli info` reads them as DEX009 / DEX013 with 1 class and 2 methods, and `validate` reports 0 issues.
