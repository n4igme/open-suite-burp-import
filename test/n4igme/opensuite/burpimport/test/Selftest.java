package n4igme.opensuite.burpimport.test;

import n4igme.opensuite.burpimport.BurpImportTool;
import n4igme.opensuite.burpimport.BurpProjectReader;
import opensuite.core.HttpMessage;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.extensions.ExtensionLoader;
import opensuite.ui.ToolHost;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Runs the extension the way Open Suite runs it, against the suite jar it was
 * compiled from.
 *
 * <p>No proprietary project file is used or needed: {@link BurpFixture} writes
 * a real object heap — header, descriptor tables, framed records, chunked
 * collections, service objects — so the same walk is exercised.
 */
public final class Selftest {

    private static final String REQUEST =
            "GET /admin?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
    private static final String RESPONSE =
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
    private static final String STREAMED_REQUEST =
            "GET /events HTTP/1.1\r\nHost: stream.example.com:8443\r\n\r\n";

    private static int failures;
    private static int checks;

    public static void main(String[] args) throws Exception {
        Path jar = Path.of(args.length > 0 ? args[0] : "dist/burp-import.jar").toAbsolutePath();
        Path project = writeProject();

        SuiteContext ctx = new SuiteContext();
        BurpImportTool tool = new BurpImportTool();

        suite("the tool contract");
        check("it is a ToolModule named 'burp import'", tool.name().equals("burp import"), tool.name());
        ToolModule.Tab[] tabs = tool.tabs();
        check("it offers one tab", tabs.length == 1, tabs.length + " tabs");
        check("the tab is 'import' with a component", "import".equals(tabs[0].title()) && tabs[0].component() != null, tabs[0].title());
        javax.swing.JMenu[] menus = tool.menus();
        check("it contributes a 'Burp import' menu with one item",
                menus != null && menus.length == 1 && "Burp import".equals(menus[0].getText())
                        && menus[0].getItemCount() == 1,
                menus == null ? "null" : menus[0].getText() + "/" + menus[0].getItemCount());

        suite("reading and importing a project");
        tool.init(ctx);
        List<String> notes = new ArrayList<>();
        int added = tool.importProject(project, notes::add);
        check("two exchanges imported", added == 2, added + " added");
        check("the store holds both, labelled 'burp'",
                ctx.store().size() == 2
                        && "burp".equals(ctx.store().get(0).tool())
                        && "burp".equals(ctx.store().get(1).tool()),
                ctx.store().size() + " entries");

        LogEntry first = ctx.store().get(0);
        check("the request bytes are the ones stored, untouched",
                java.util.Arrays.equals(first.request().raw(), REQUEST.getBytes(StandardCharsets.ISO_8859_1)),
                new String(first.request().raw(), StandardCharsets.ISO_8859_1).replace("\r\n", "\\r\\n"));
        check("the response bytes are the ones stored, untouched",
                first.response() != null
                        && java.util.Arrays.equals(first.response().raw(), RESPONSE.getBytes(StandardCharsets.ISO_8859_1)),
                first.response() == null ? "no response" : new String(first.response().raw(), StandardCharsets.ISO_8859_1).replace("\r\n", "\\r\\n"));

        LogEntry second = ctx.store().get(1);
        check("an https exchange on 8443 keeps https and its port",
                second.service() != null && second.service().secure() && second.service().port() == 8443
                        && "stream.example.com".equals(second.service().host()),
                second.service() == null ? "no service" : second.service().host() + ":" + second.service().port() + " secure=" + second.service().secure());

        suite("what the reader reports");
        BurpProjectReader.Stats stats;
        try (BurpProjectReader reader = BurpProjectReader.open(project)) {
            stats = reader.stream(e -> { });
            check("the project name comes out of the file",
                    "fixture-engagement".equals(reader.info().projectName()), reader.info().projectName());
            check("schema and size are read", reader.info().schemaCurrent() > 0 && reader.info().fileSize() == Files.size(project),
                    "schema " + reader.info().schemaCurrent() + ", " + reader.info().fileSize() + " bytes");
        }
        check("two entries, one with response bytes", stats.entries() == 2 && stats.withResponse() == 1,
                "entries " + stats.entries() + ", with response " + stats.withResponse() + ", streamed " + stats.streamed());

        suite("a file that is not a project");
        int before = ctx.store().size();
        boolean refused = false;
        String why = "";
        try {
            tool.importProject(notAProject(), s -> { });
        } catch (RuntimeException e) {
            refused = true;
            why = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        check("it is refused, and nothing is added to the history", refused && ctx.store().size() == before, why);

        suite("loaded the way Open Suite loads it");
        loadThroughSuite(ctx, jar);

        System.out.println();
        System.out.println(checks + " checks, " + failures + " failed");
        if (failures > 0) System.exit(1);
    }

    // ------------------------------------------------------- the loader's view

    private static void loadThroughSuite(SuiteContext ctx, Path jar) throws Exception {
        check("the jar carries no class of the suite's", !jarHasSuiteClasses(jar), jar.getFileName().toString());
        check("the jar names its entry point in META-INF/services", jarNamesEntryPoint(jar), "META-INF/services");

        List<ToolModule> added = new CopyOnWriteArrayList<>();
        CountDownLatch loaded = new CountDownLatch(1);
        ToolHost host = new ToolHost() {
            @Override public void toolAdded(ToolModule m) { added.add(m); loaded.countDown(); }
            @Override public void toolRemoved(ToolModule m) { added.remove(m); }
        };
        Path list = Files.createTempDirectory("opensuite-ext-list").resolve("extensions.tsv");
        ExtensionLoader loader = new ExtensionLoader(ctx, host, list);
        loader.add("Java", jar.toFile(), true);

        boolean arrived = loaded.await(30, TimeUnit.SECONDS);
        check("the suite loads the jar as a tool", arrived && added.size() == 1,
                arrived ? added.size() + " tools added" : "not loaded in 30s");
        if (!arrived || added.isEmpty()) return;

        ToolModule module = added.get(0);
        check("the shell wraps it in its own guarded module, off the event thread",
                module.getClass().getName().equals("opensuite.extensions.GuardedModule"),
                module.getClass().getName());
        check("under the name it declares", "burp import".equals(module.name()), module.name());
        check("with its tab built off the event thread", module.tabs().length == 1, module.tabs().length + " tabs");
        loader.close();
    }

    private static boolean jarHasSuiteClasses(Path jar) throws Exception {
        try (JarFile jf = new JarFile(jar.toFile())) {
            for (JarEntry e : java.util.Collections.list(jf.entries())) {
                if (e.getName().startsWith("opensuite/") || e.getName().equals("module-info.class")) return true;
            }
        }
        return false;
    }

    private static boolean jarNamesEntryPoint(Path jar) throws Exception {
        try (JarFile jf = new JarFile(jar.toFile())) {
            JarEntry e = jf.getJarEntry("META-INF/services/opensuite.core.ToolModule");
            if (e == null) return false;
            String named = new String(jf.getInputStream(e).readAllBytes(), StandardCharsets.UTF_8).trim();
            return named.equals(BurpImportTool.class.getName()) && jf.getJarEntry(named.replace('.', '/') + ".class") != null;
        }
    }

    // ------------------------------------------------------------------ fixture

    private static Path writeProject() throws Exception {
        byte[] project = new BurpFixture().build("fixture-engagement", List.of(
                BurpFixture.item("example.com", 443, true, REQUEST, RESPONSE),
                BurpFixture.item("stream.example.com", 8443, true, STREAMED_REQUEST)));
        Path file = Files.createTempFile("burp-import-selftest-", ".burp");
        file.toFile().deleteOnExit();
        Files.write(file, project);
        return file;
    }

    private static Path notAProject() throws Exception {
        Path file = Files.createTempFile("burp-import-bogus-", ".burp");
        file.toFile().deleteOnExit();
        Files.write(file, "this is not a project file, it is a sentence".getBytes(StandardCharsets.UTF_8));
        return file;
    }

    // ------------------------------------------------------------------ output

    private static String current;

    private static void suite(String title) {
        current = title;
        System.out.println();
        System.out.println("== " + title);
    }

    private static void check(String what, boolean ok, Object observed) {
        checks++;
        if (!ok) failures++;
        System.out.println((ok ? "  ok   " : "  FAIL ") + what + "  [" + current + "]"
                + (ok ? "" : "  -> " + observed));
    }
}
