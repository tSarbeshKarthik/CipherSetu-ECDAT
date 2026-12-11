import java.security.MessageDigest;
import java.security.Signature;

class DigestSignatureExample {
    void run() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        Signature ecdsa = Signature.getInstance("SHA256withECDSA");
    }
}
