package hack.jynxified.jheap_anonymizer.app;

import com.sun.management.HotSpotDiagnosticMXBean;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Generates a real HotSpot heap dump of roughly 4 GiB for manual tests of the anonymizer.
 * <p>
 * This is not a JUnit test and is deliberately not matched by Surefire's include patterns, so it never runs
 * during a regular Maven build. Start it manually via its {@code main} method, e.g.:
 * <pre>
 * mvn test-compile
 * java -cp target/test-classes hack.jynxified.jheap_anonymizer.app.LargeHeapDumpGenerator [targetFile] [sizeInMiB]
 * </pre>
 * Defaults: {@code target/heapdumps/large-heap-dump.hprof} and an approximate dump file size of 4096 MiB. If the
 * current JVM's maximum heap is too small, the generator restarts itself in a child JVM with a sufficient
 * {@code -Xmx}. For the default size the machine needs about 4.5 GiB of free RAM and 4 GiB of free disk space.
 */
public final class LargeHeapDumpGenerator {

    private static final long MIB = 1024L * 1024L;
    private static final long HEAP_HEADROOM = 1536L * MIB;
    private static final int CUSTOMERS_PER_ROUND = 20_000;
    private static final String[] FIRST_NAMES = {"James", "Mary", "John", "Linda", "Michael", "Jennifer", "Robert", "Ashley"};
    private static final String[] LAST_NAMES = {"Smith", "Johnson", "Williams", "Brown", "Jones", "Miller"};
    private static final String[] PRODUCTS = {"Laptop", "Monitor", "Keyboard", "Mouse", "Headset", "Dock", "Cable"};
    private static final String[] STREETS = {"Main Street", "Oak Avenue", "Maple Drive", "Elm Street", "Park Avenue"};
    private static final String[] CITIES = {"New York", "Chicago", "Houston", "Phoenix", "Seattle", "Denver"};
    private static final String[] STATES = {"NY", "IL", "TX", "AZ", "WA", "CO"};

    /** Strongly reachable root that keeps the whole generated object graph alive until the dump is written. */
    private static final List<Object> RETAINED = new ArrayList<>();

    private LargeHeapDumpGenerator() {
    }

    public static void main(final String[] args) throws IOException, InterruptedException {
        final Path targetFile = Path.of(args.length > 0 ? args[0] : "target/heapdumps/large-heap-dump.hprof");
        final long dumpBytes = (args.length > 1 ? Long.parseLong(args[1]) : 4096L) * MIB;
        // HPROF writes every reference as an 8-byte ID plus record headers, so the file ends up roughly 4/3 of the
        // live heap (with compressed oops). Size the live heap accordingly to hit the requested file size.
        final long targetBytes = dumpBytes * 3 / 4;

        if (Runtime.getRuntime().maxMemory() < targetBytes + HEAP_HEADROOM - 256L * MIB) {
            System.exit(relaunchWithLargerHeap(targetFile, dumpBytes, targetBytes));
        }

        fillHeap(targetBytes);
        writeHeapDump(targetFile);
    }

    private static int relaunchWithLargerHeap(final Path targetFile, final long dumpBytes, final long targetBytes)
            throws IOException, InterruptedException {
        final String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        final String xmx = "-Xmx" + ((targetBytes + HEAP_HEADROOM) / MIB) + "m";
        System.out.println("Restarting in a child JVM with " + xmx + " ...");
        return new ProcessBuilder(java, xmx, "-cp", System.getProperty("java.class.path"),
                LargeHeapDumpGenerator.class.getName(), targetFile.toString(), String.valueOf(dumpBytes / MIB))
                .inheritIO()
                .start()
                .waitFor();
    }

    private static void fillHeap(final long targetBytes) {
        final MemoryMXBean memory = ManagementFactory.getMemoryMXBean();
        final Random random = new Random(42L);
        final Map<String, Customer> customersByEmail = new HashMap<>();
        RETAINED.add(customersByEmail);
        long nextId = 0;

        while (true) {
            for (int i = 0; i < CUSTOMERS_PER_ROUND; i++) {
                final Customer customer = newCustomer(nextId++, random);
                customersByEmail.put(customer.email, customer);
            }
            // Mix in some larger primitive arrays, as typical for buffers and caches.
            RETAINED.add(new byte[1 + random.nextInt(4 * (int) MIB)]);
            RETAINED.add(new long[1 + random.nextInt(64 * 1024)]);

            if (memory.getHeapMemoryUsage().getUsed() >= targetBytes) {
                System.gc();
                final long used = memory.getHeapMemoryUsage().getUsed();
                System.out.printf("Live heap: %,d MiB (%,d customers)%n", used / MIB, nextId);
                if (used >= targetBytes) {
                    return;
                }
            }
        }
    }

    private static Customer newCustomer(final long id, final Random random) {
        final String firstName = FIRST_NAMES[random.nextInt(FIRST_NAMES.length)];
        final String lastName = LAST_NAMES[random.nextInt(LAST_NAMES.length)];
        final int cityIndex = random.nextInt(CITIES.length);
        final Address address = new Address(
                (1 + random.nextInt(9999)) + " " + STREETS[random.nextInt(STREETS.length)],
                CITIES[cityIndex],
                STATES[cityIndex],
                String.format("%05d", random.nextInt(100_000)));
        final Customer customer = new Customer(id, firstName + " " + lastName,
                (firstName + "." + lastName + "." + id + "@example.com").toLowerCase(),
                18 + random.nextInt(70), random.nextBoolean(), address);

        final int orderCount = random.nextInt(6);
        for (int i = 0; i < orderCount; i++) {
            final int[] quantities = new int[1 + random.nextInt(8)];
            for (int q = 0; q < quantities.length; q++) {
                quantities[q] = 1 + random.nextInt(10);
            }
            customer.orders.add(new Order(id * 10 + i, PRODUCTS[random.nextInt(PRODUCTS.length)],
                    random.nextDouble() * 2000.0, quantities, customer));
        }
        return customer;
    }

    private static void writeHeapDump(final Path targetFile) throws IOException {
        if (targetFile.toAbsolutePath().getParent() != null) {
            Files.createDirectories(targetFile.toAbsolutePath().getParent());
        }
        Files.deleteIfExists(targetFile);
        System.out.println("Writing heap dump to " + targetFile.toAbsolutePath() + " ...");
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class).dumpHeap(targetFile.toString(), true);
        System.out.printf("Done: %,d MiB%n", Files.size(targetFile) / MIB);
    }

    private static final class Customer {
        private final long id;
        private final String name;
        private final String email;
        private final int age;
        private final boolean premium;
        private final Address address;
        private final List<Order> orders = new ArrayList<>(4);

        private Customer(final long id, final String name, final String email, final int age, final boolean premium,
                         final Address address) {
            this.id = id;
            this.name = name;
            this.email = email;
            this.age = age;
            this.premium = premium;
            this.address = address;
        }
    }

    private record Address(String street, String city, String state, String zipCode) {
    }

    private record Order(long orderId, String product, double amount, int[] quantities, Customer customer) {
    }
}
