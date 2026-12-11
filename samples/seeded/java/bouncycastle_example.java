import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.signers.ECDSASigner;

class BouncyCastleExample {
    void run() {
        SHA256Digest digest = new SHA256Digest();
        HMac hmac = new HMac(digest);
        ECDSASigner signer = new ECDSASigner();
    }
}
