import android.content.Context;
import android.content.SharedPreferences;
import androidx.biometric.BiometricPrompt;
import androidx.security.crypto.EncryptedFile;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;
import java.io.File;
import java.security.Signature;

class AndroidX {
    void store(Context ctx, File file) throws Exception {
        MasterKey key = new MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();  // expect: AES-256-GCM | secret key |  | 256, AES-256-GCM | secret key | generate-key | 256,  | key storage | configure |,  | key storage | configure |, AES-256-GCM | AEAD |  | 256
        SharedPreferences prefs = EncryptedSharedPreferences.create(ctx, "f", key,  // expect: AES-256-SIV | AEAD | encrypt | 256, AES-256-GCM | AEAD | encrypt | 256
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,  // expect: AES-256-SIV | AEAD |  | 256
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);  // expect: AES-256-GCM | AEAD |  | 256
        new EncryptedFile.Builder(ctx, file, key, EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build()  // expect: AES-256-GCM | AEAD |  | 256, AES-256-GCM | AEAD | encrypt | 256, AES-256-GCM | AEAD | configure | 256, AES-256-GCM | AEAD |  | 256
                .openFileOutput();
    }

    void prompt(BiometricPrompt prompt, BiometricPrompt.PromptInfo info) throws Exception {  // expect:  | library |  |
        Signature sig = Signature.getInstance("SHA256withECDSA");  // expect:  | signature |  |, ECDSA-SHA-256 | signature |  |
        prompt.authenticate(info, new BiometricPrompt.CryptoObject(sig));  // expect:  | library |  |, ECDSA-SHA-256 | signature |  |
    }

    void legacy(Context ctx, File file) throws Exception {
        String alias = androidx.security.crypto.MasterKeys.getOrCreate(androidx.security.crypto.MasterKeys.AES256_GCM_SPEC);  // expect: AES-256-GCM | AEAD |  | 256, AES-256-GCM | secret key | generate-key | 256
        new EncryptedFile.Builder(file, ctx, alias, EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build().openFileInput();  // expect: AES-256-GCM | AEAD |  | 256, AES-256-GCM | AEAD |  | 256, AES-256-GCM | AEAD | configure | 256, AES-256-GCM | AEAD | decrypt | 256
    }
}
