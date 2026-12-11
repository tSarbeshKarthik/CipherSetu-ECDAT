import javax.crypto.Mac;
import javax.crypto.KeyAgreement;

class HmacEcdhExample {
    void run() throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
    }
}
