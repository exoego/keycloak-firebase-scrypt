package net.exoego.keycloak.firebase;

import java.util.Random;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * The inner functions of scrypt, with the Firebase default rounds of 8. A login calls blockMix 2 * 2^mem_cost times.
 * They are short, so they show small changes that the full derivation hides in its noise.
 */
@State(Scope.Benchmark)
public class ScryptCoreBenchmark {

    private static final int ROUNDS = 8;

    private int[] block;
    private int[] mixed;
    private int[] scratch;
    private int[] salsa;

    @Setup
    public void setup() {
        Random random = new Random(42);
        block = random.ints(32 * ROUNDS).toArray();
        mixed = new int[block.length];
        scratch = new int[16];
        salsa = random.ints(16).toArray();
    }

    @Benchmark
    public int[] blockMix() {
        Scrypt.blockMix(block, 0, mixed, 0, ROUNDS, scratch);
        return mixed;
    }

    // Each call feeds the previous output back in, so the JIT cannot fold the work away.
    @Benchmark
    public int[] salsa20_8() {
        Scrypt.salsa20_8(salsa);
        return salsa;
    }
}
