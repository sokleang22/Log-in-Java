import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class Main {
    private static final int SALT_LENGTH = 16;
    private static final int HASH_BITS = 256;
    private static final int ITERATIONS = 120_000;

    private static final Scanner input = new Scanner(System.in);
    private static final SecureRandom random = new SecureRandom();
    private static final Map<String, Account> accounts = new HashMap<>();

    public static void main(String[] args) {
        while (true) {
            System.out.println("\n=== Welcome ===");
            System.out.println("1. Registers");
            System.out.println("2. Log in to your account");
            System.out.println("3. Exit from here");
            System.out.print("Choose an option down here: ");

            String choice = input.nextLine().trim();
            switch (choice) {
                case "1":
                    register();
                    break;
                case "2":
                    login();
                    break;
                case "3":
                    System.out.println("Goodbye man see you again!");
                    return;
                default:
                    System.out.println("Please enter 1, 2, or 3.");
            }
        }
    }

    private static void register() {
        System.out.print("Choose a username: ");
        String username = input.nextLine().trim();

        if (username.isEmpty()) {
            System.out.println("Username cannot be empty.");
            return;
        }
        if (accounts.containsKey(username.toLowerCase())) {
            System.out.println("That username is already registered.");
            return;
        }

        System.out.print("Choose a password (at least 8 characters): ");
        char[] password = input.nextLine().toCharArray();
        if (password.length < 8) {
            Arrays.fill(password, '\0');
            System.out.println("Password must be at least 8 characters long.");
            return;
        }

        byte[] salt = new byte[SALT_LENGTH];
        random.nextBytes(salt);
        byte[] passwordHash = hashPassword(password, salt);
        Arrays.fill(password, '\0');
        accounts.put(username.toLowerCase(), new Account(username, salt, passwordHash));
        System.out.println("Registration successful. You can now log in.");
    }

    private static void login() {
        System.out.print("Username: ");
        String username = input.nextLine().trim();
        System.out.print("Password: ");
        char[] password = input.nextLine().toCharArray();

        Account account = accounts.get(username.toLowerCase());
        if (account == null) {
            Arrays.fill(password, '\0');
            System.out.println("Incorrect username or password.");
            return;
        }

        byte[] enteredHash = hashPassword(password, account.salt);
        Arrays.fill(password, '\0');
        if (MessageDigest.isEqual(enteredHash, account.passwordHash)) {
            System.out.println("Login successful. Welcome, " + account.username + "!");
        } else {
            System.out.println("Incorrect username or password.");
        }
    }

    private static byte[] hashPassword(char[] password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, HASH_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("Could not securely process the password.", e);
        } finally {
            spec.clearPassword();
        }
    }

    private static class Account {
        private final String username;
        private final byte[] salt;
        private final byte[] passwordHash;

        private Account(String username, byte[] salt, byte[] passwordHash) {
            this.username = username;
            this.salt = salt;
            this.passwordHash = passwordHash;
        }
    }
}
