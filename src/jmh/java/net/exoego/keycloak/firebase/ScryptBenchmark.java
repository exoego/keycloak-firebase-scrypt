package net.exoego.keycloak.firebase;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * The scrypt key derivation that dominates a login.
 */
@State(Scope.Benchmark)
public class ScryptBenchmark {

    private static final byte[] PASSWORD = "hunter2".getBytes(StandardCharsets.UTF_8);
    // The user salt followed by the salt separator, as FirebaseScrypt passes it.
    private static final byte[] SALT = concat(Base64.getDecoder().decode(FirebaseScryptVectors.HUNTER2_SALT),
            Base64.getDecoder().decode(FirebaseScryptVectors.SALT_SEPARATOR));

    // "rounds,mem_cost". The first is the Firebase default. The second is a small setting, where the fixed costs
    // around the scrypt core weigh more.
    @Param({"8,14", "4,10"})
    public String params;

    private int rounds;
    private int memCost;

    @Setup
    public void setup() {
        String[] parts = params.split(",");
        rounds = Integer.parseInt(parts[0]);
        memCost = Integer.parseInt(parts[1]);
    }

    @Benchmark
    public byte[] derive() {
        return Scrypt.derive(PASSWORD, SALT, memCost, rounds, 32);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
