import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
class AuthService {
  void run() throws Exception {
    KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");
    Signature s = Signature.getInstance("SHA256withRSA");
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
  }
}
