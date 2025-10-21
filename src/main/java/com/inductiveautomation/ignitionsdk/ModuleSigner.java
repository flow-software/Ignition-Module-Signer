package com.inductiveautomation.ignitionsdk;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.callback.UnsupportedCallbackException;

import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.CommandLineParser;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.io.IOUtils;
import org.apache.commons.io.output.NullOutputStream;

@SuppressWarnings("restriction")
public class ModuleSigner {

    private final PrivateKey privateKey;
    private final InputStream chainInputStream;

    public ModuleSigner(PrivateKey privateKey, InputStream chainInputStream) {
        this.privateKey = privateKey;
        this.chainInputStream = chainInputStream;
    }

    public void signModule(File moduleFileIn, File moduleFileOut) throws IOException {
        signModule(System.out, moduleFileIn, moduleFileOut);
    }

    public void signModule(PrintStream printStream, File moduleFileIn, File moduleFileOut) throws IOException {
        /** Filename -> Base64-encoded SHA256withRSA asymmetric signature of file contents. */
        Properties signatures = new Properties();

        ZipMap zipMap = new ZipMap(moduleFileIn);

        for (String fileName : zipMap.keySet()) {
            ZipMapFile file = zipMap.get(fileName);
            if (!file.isDirectory()) {
                fileName = "/" + fileName;
                printStream.println("--- signing ---");
                printStream.println(fileName);

                try {
                    byte[] sig = asymmetricSignature(privateKey, file.getBytes());
                    String b64 = Base64.getEncoder().encodeToString(sig);

                    signatures.put(fileName, b64);

                    printStream.println("signature: " + Arrays.toString(sig));
                    printStream.println("signature_b64: " + b64);
                } catch (GeneralSecurityException e) {
                    throw new IOException("signing failed", e);
                }
            }
        }

        // Write out the signatures properties to the zip file
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        signatures.store(pw, null);
        pw.flush();
        pw.close();

        zipMap.put("signatures.properties", sw.toString().getBytes());

        // Write out the cert chain to the zip file
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        IOUtils.copy(chainInputStream, bos);
        bos.flush();

        ZipMapFile certFile = new ZipMapFile(bos.toByteArray(), false);
        zipMap.put("certificates.p7b", certFile);

        // Finally, write out the full signed module
        zipMap.writeToFile(moduleFileOut);
    }


    private static byte[] asymmetricSignature(PrivateKey privateKey, byte[] bs) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);

        signature.update(bs);

        return signature.sign();
    }


    /**
     * Extracts the certificate chain from a KeyStore and converts it to PKCS#7 (P7B) format.
     * This is used when working with PKCS11 tokens where the certificate chain is stored on the token.
     *
     * @param keyStore the KeyStore containing the certificate chain
     * @param alias the alias of the certificate
     * @return InputStream containing the certificate chain in PKCS#7 format
     * @throws GeneralSecurityException if the certificate chain cannot be retrieved or converted
     * @throws IOException if there's an error creating the PKCS#7 structure
     */
    private static InputStream extractCertificateChainFromKeyStore(KeyStore keyStore, String alias)
            throws GeneralSecurityException, IOException {
        try {
            Certificate[] certChain = keyStore.getCertificateChain(alias);

            if (certChain == null || certChain.length == 0) {
                throw new GeneralSecurityException(
                    "No certificate chain found for alias '" + alias + "'. " +
                    "Please ensure the alias is correct and the certificate chain is present on the token."
                );
            }

            // Convert Certificate[] to List<X509Certificate>
            List<X509Certificate> x509Certs = new ArrayList<>();
            for (Certificate cert : certChain) {
                if (cert instanceof X509Certificate) {
                    x509Certs.add((X509Certificate) cert);
                }
            }

            if (x509Certs.isEmpty()) {
                throw new GeneralSecurityException(
                    "No X.509 certificates found in chain for alias '" + alias + "'"
                );
            }

            // Create certificate chain for the module
            // Write certificates as concatenated DER-encoded certificates
            // The KeyStore returns them in the correct order: signer first, then intermediates, then root
            // This format is compatible with Ignition's module verification
            ByteArrayOutputStream certBytesStream = new ByteArrayOutputStream();

            for (X509Certificate cert : x509Certs) {
                byte[] certBytes = cert.getEncoded();
                certBytesStream.write(certBytes);
            }

            byte[] allCertBytes = certBytesStream.toByteArray();
            return new ByteArrayInputStream(allCertBytes);
        } catch (CertificateEncodingException e) {
            throw new GeneralSecurityException("Failed to encode certificate chain to PKCS#7 format", e);
        }
    }

    /**
     * CallbackHandler for PKCS11 PIN entry.
     * This allows the SafeNet client or Java to prompt for the PIN.
     */
    private static class PKCS11CallbackHandler implements CallbackHandler {
        private final char[] pin;

        public PKCS11CallbackHandler(char[] pin) {
            this.pin = pin;
        }

        @Override
        public void handle(Callback[] callbacks) throws IOException, UnsupportedCallbackException {
            for (Callback callback : callbacks) {
                if (callback instanceof PasswordCallback) {
                    PasswordCallback pc = (PasswordCallback) callback;
                    if (pin != null) {
                        pc.setPassword(pin);
                    } else {
                        // If no PIN provided, let the PKCS11 provider handle it
                        // This may trigger the SafeNet client GUI prompt
                        pc.setPassword(null);
                    }
                } else {
                    throw new UnsupportedCallbackException(callback, "Unsupported callback");
                }
            }
        }
    }

    public static class Main {

        public static final String OPT_KEY_STORE = "keystore";
        public static final String OPT_KEY_STORE_PWD = "keystore-pwd";
        public static final String OPT_ALIAS = "alias";
        public static final String OPT_ALIAS_PWD = "alias-pwd";
        public static final String OPT_CHAIN = "chain";
        public static final String OPT_MODULE_IN = "module-in";
        public static final String OPT_MODULE_OUT = "module-out";
        public static final String OPT_PKCS11_CFG = "pkcs11-cfg";
        public static final String OPT_VERBOSE = "verbose";

        public static void main(String[] args) throws Exception {
            CommandLineParser parser = new DefaultParser();
            CommandLine commandLine = parser.parse(makeOptions(), args);

            KeyStore keyStore;
            String keyStorePwd = commandLine.getOptionValue(OPT_KEY_STORE_PWD, "");
            String alias = commandLine.getOptionValue(OPT_ALIAS);
            String aliasPwd = commandLine.getOptionValue(OPT_ALIAS_PWD, "");
            boolean usingPkcs11 = commandLine.hasOption(OPT_PKCS11_CFG);

            if (usingPkcs11) {
                // PKCS11 mode - load certificate and private key from hardware token
                Provider p = Security.getProvider("SunPKCS11");
                p = p.configure(commandLine.getOptionValue(OPT_PKCS11_CFG));
                Security.addProvider(p);
                keyStore = KeyStore.getInstance("PKCS11", p);

                // For PKCS11, we need to provide a password/PIN to avoid the callback error
                // If keystore-pwd is provided, use it; otherwise use empty array which may
                // trigger the SafeNet GUI prompt, or require --keystore-pwd to be provided
                char[] pin;
                if (!keyStorePwd.isEmpty()) {
                    pin = keyStorePwd.toCharArray();
                } else {
                    // Use a callback handler to trigger the SafeNet prompt
                    KeyStore.CallbackHandlerProtection chp =
                        new KeyStore.CallbackHandlerProtection(new PKCS11CallbackHandler(null));

                    KeyStore.Builder builder = KeyStore.Builder.newInstance("PKCS11", p, chp);
                    keyStore = builder.getKeyStore();
                    pin = null; // Already loaded via builder
                }

                // Only call load if we haven't used the builder
                if (pin != null) {
                    keyStore.load(null, pin);
                }
            } else {
                // Traditional keystore mode (JKS or PFX)
                if (!commandLine.hasOption(OPT_KEY_STORE)) {
                    System.err.println("Error: --keystore is required when not using PKCS11");
                    System.exit(-1);
                }

                File keyStoreFile = new File(commandLine.getOptionValue(OPT_KEY_STORE));
                String keyStoreType = keyStoreFile.getCanonicalPath().endsWith("pfx") ? "pkcs12" : "jks";

                keyStore = KeyStore.getInstance(keyStoreType);
                keyStore.load(new FileInputStream(keyStoreFile), keyStorePwd.toCharArray());
            }

            // For PKCS11, alias password might not be needed (token handles it)
            // Try with empty password first for PKCS11, fall back to provided password
            Key privateKey;
            if (usingPkcs11 && aliasPwd.isEmpty()) {
                privateKey = keyStore.getKey(alias, null);
            } else {
                privateKey = keyStore.getKey(alias, aliasPwd.toCharArray());
            }

            if (privateKey == null || !privateKey.getAlgorithm().equalsIgnoreCase("RSA")) {
                System.err.println("Error: No RSA PrivateKey found for alias '" + alias + "'.");
                System.err.println("Available aliases in keystore:");
                java.util.Enumeration<String> aliases = keyStore.aliases();
                while (aliases.hasMoreElements()) {
                    System.err.println("  - " + aliases.nextElement());
                }
                System.exit(-1);
            }

            // Handle certificate chain - either from file or extracted from PKCS11 token
            InputStream chainInputStream;
            if (commandLine.hasOption(OPT_CHAIN)) {
                // Use provided certificate chain file
                chainInputStream = new FileInputStream(commandLine.getOptionValue(OPT_CHAIN));
            } else if (usingPkcs11) {
                // Extract certificate chain from PKCS11 token
                System.out.println("Extracting certificate chain from PKCS11 token for alias '" + alias + "'...");
                chainInputStream = extractCertificateChainFromKeyStore(keyStore, alias);
            } else {
                // Neither chain file nor PKCS11 - this is an error
                System.err.println("Error: --chain is required when not using PKCS11");
                System.exit(-1);
                return; // unreachable, but satisfies compiler
            }

            File moduleIn = new File(commandLine.getOptionValue(OPT_MODULE_IN));
            File moduleOut = new File(commandLine.getOptionValue(OPT_MODULE_OUT));

            ModuleSigner moduleSigner = new ModuleSigner((PrivateKey) privateKey, chainInputStream);

            PrintStream printStream = commandLine.hasOption(OPT_VERBOSE) ?
                    System.out : new PrintStream(NullOutputStream.NULL_OUTPUT_STREAM);

            moduleSigner.signModule(printStream, moduleIn, moduleOut);

            System.out.println("Module signed successfully: " + moduleOut.getAbsolutePath());
        }

        private static Options makeOptions() {
            Option keyStore = Option.builder()
                    .longOpt(OPT_KEY_STORE)
                    .required(false)
                    .hasArg()
                    .build();

            Option keyStorePassword = Option.builder()
                    .longOpt(OPT_KEY_STORE_PWD)
                    .hasArg()
                    .build();

            Option alias = Option.builder()
                    .longOpt(OPT_ALIAS)
                    .required()
                    .hasArg()
                    .build();

            Option aliasPassword = Option.builder()
                    .longOpt(OPT_ALIAS_PWD)
                    .hasArg()
                    .build();

            Option chain = Option.builder()
                    .longOpt(OPT_CHAIN)
                    .required(false)
                    .hasArg()
                    .build();

            Option moduleIn = Option.builder()
                    .longOpt(OPT_MODULE_IN)
                    .required()
                    .hasArg()
                    .build();

            Option moduleOut = Option.builder()
                    .longOpt(OPT_MODULE_OUT)
                    .required()
                    .hasArg()
                    .build();

            Option pkcs11Cfg = Option.builder()
                    .longOpt(OPT_PKCS11_CFG)
                    .required(false)
                    .hasArg()
                    .build();

            Option verbose = Option.builder("v")
                    .longOpt(OPT_VERBOSE)
                    .required(false)
                    .build();

            return new Options()
                    .addOption(keyStore)
                    .addOption(keyStorePassword)
                    .addOption(alias)
                    .addOption(aliasPassword)
                    .addOption(chain)
                    .addOption(moduleIn)
                    .addOption(moduleOut)
                    .addOption(pkcs11Cfg)
                    .addOption(verbose);
        }

    }

}
