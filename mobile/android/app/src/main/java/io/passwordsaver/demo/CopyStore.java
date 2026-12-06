package io.passwordsaver.demo;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import io.passwordsaver.mobileapi.Flow;
import io.passwordsaver.mobileapi.Mobileapi;
import java.io.*;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/**
 * One atomic internal file holds ciphertext and a DEK wrapped by Android Keystore. Device pairing
 * private keys never persist. No backup/export/logging is enabled.
 */
final class CopyStore {
  private static final String ALIAS = "passwordsaver-transfer-demo-copy-v1";
  private static final int MAX = 9 * 1024 * 1024;
  private final AtomicFile file;

  CopyStore(File directory) {
    file = new AtomicFile(new File(directory, "verified-copy.bin"));
  }

  boolean exists() {
    return file.getBaseFile().isFile();
  }

  private SecretKey wrappingKey() throws Exception {
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    store.load(null);
    if (!store.containsAlias(ALIAS)) {
      KeyGenerator generator =
          KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
      generator.init(
          new KeyGenParameterSpec.Builder(
                  ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
              .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
              .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
              .setKeySize(256)
              .setUnlockedDeviceRequired(true)
              .build());
      generator.generateKey();
    }
    return (SecretKey) store.getKey(ALIAS, null);
  }

  synchronized void save(Flow flow) throws Exception {
    byte[] key = Mobileapi.newCopyKey();
    try {
      byte[] sealed = flow.sealCopy(key);
      // Authenticate before publishing a file/list entry, including the zero-record case.
      Mobileapi.openCopy(sealed, key);
      Cipher wrap = Cipher.getInstance("AES/GCM/NoPadding");
      wrap.init(Cipher.ENCRYPT_MODE, wrappingKey());
      wrap.updateAAD(
          "PasswordSaver/android/copy-key/v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
      byte[] wrapped = wrap.doFinal(key);
      FileOutputStream stream = null;
      try {
        stream = file.startWrite();
        DataOutputStream out = new DataOutputStream(stream);
        out.writeInt(1);
        out.write(wrap.getIV());
        out.writeInt(wrapped.length);
        out.write(wrapped);
        out.writeInt(sealed.length);
        out.write(sealed);
        out.flush();
        file.finishWrite(stream);
      } catch (Exception e) {
        if (stream != null) file.failWrite(stream);
        throw e;
      }
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  synchronized String open() throws Exception {
    if (file.getBaseFile().length() > MAX) throw new IOException("copy size");
    byte[] key = null;
    try (DataInputStream in = new DataInputStream(file.openRead())) {
      if (in.readInt() != 1) throw new IOException("copy version");
      byte[] nonce = new byte[12];
      in.readFully(nonce);
      int n = in.readInt();
      if (n != 48) throw new IOException("wrapped key size");
      byte[] wrapped = new byte[n];
      in.readFully(wrapped);
      int size = in.readInt();
      if (size < 28 || size > MAX) throw new IOException("sealed copy size");
      byte[] sealed = new byte[size];
      in.readFully(sealed);
      if (in.read() != -1) throw new IOException("copy trailing data");
      Cipher wrap = Cipher.getInstance("AES/GCM/NoPadding");
      wrap.init(Cipher.DECRYPT_MODE, wrappingKey(), new GCMParameterSpec(128, nonce));
      wrap.updateAAD(
          "PasswordSaver/android/copy-key/v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
      key = wrap.doFinal(wrapped);
      return Mobileapi.openCopy(sealed, key);
    } finally {
      if (key != null) Arrays.fill(key, (byte) 0);
    }
  }
}
