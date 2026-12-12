// No line here names a library symbol: a project class called Cipher, a
// method of a value of unknown type, a library class named without an
// import, and a class outside the catalogs.
package example;

import java.util.Random;

class Plain {
    static class Cipher {
        static Cipher getInstance(String name) {
            return new Cipher();
        }
    }

    byte[] run(Object factory) {
        Cipher c = Cipher.getInstance("AES");
        Object md = factory.getInstance("MD5");
        MessageDigest digest = null;
        byte[] out = new byte[16];
        new Random().nextBytes(out);
        return out;
    }
}
