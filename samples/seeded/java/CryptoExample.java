import javax.crypto.Cipher;
import java.security.KeyPairGenerator;

class CryptoExample {
    void run() throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    }
}
