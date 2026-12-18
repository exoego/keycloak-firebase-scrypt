package net.exoego.keycloak.firebase;

import java.util.Base64;

import org.keycloak.credential.CredentialModel;
import org.keycloak.models.credential.PasswordCredentialModel;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

import static net.exoego.keycloak.firebase.FirebaseScryptVectors.HUNTER2_HASH;
import static net.exoego.keycloak.firebase.FirebaseScryptVectors.HUNTER2_SALT;
import static net.exoego.keycloak.firebase.FirebaseScryptVectors.KEY_01;
import static net.exoego.keycloak.firebase.FirebaseScryptVectors.MEM_COST;
import static net.exoego.keycloak.firebase.FirebaseScryptVectors.ROUNDS;
import static net.exoego.keycloak.firebase.FirebaseScryptVectors.SALT_SEPARATOR;

/**
 * One login of a user imported from Firebase, with the default Firebase parameters (rounds 8, mem_cost 14).
 */
@State(Scope.Benchmark)
public class VerifyBenchmark {

    private FirebaseScryptPasswordHashProvider provider;
    private PasswordCredentialModel credential;

    @Setup
    public void setup() {
        Base64.Decoder base64 = Base64.getDecoder();
        provider = new FirebaseScryptPasswordHashProvider(base64.decode(KEY_01), base64.decode(SALT_SEPARATOR),
                ROUNDS, MEM_COST);

        CredentialModel model = new CredentialModel();
        model.setType(PasswordCredentialModel.TYPE);
        model.setCredentialData("{\"hashIterations\":8,\"algorithm\":\"firebase-scrypt\",\"algorithmData\":{}}");
        model.setSecretData("{\"value\":\"" + HUNTER2_HASH + "\",\"salt\":\"" + HUNTER2_SALT + "\",\"algorithmData\":{}}");
        credential = PasswordCredentialModel.createFromCredentialModel(model);

        if (!provider.verify("hunter2", credential) || provider.verify("hunter3", credential)) {
            throw new IllegalStateException("the provider does not verify the test vector");
        }
    }

    // A wrong password costs the same, because the whole hash is computed before the comparison.
    @Benchmark
    public boolean verify() {
        return provider.verify("hunter2", credential);
    }
}
