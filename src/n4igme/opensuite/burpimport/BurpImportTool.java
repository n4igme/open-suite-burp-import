package n4igme.opensuite.burpimport;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.event.ActionEvent;
import java.io.File;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Imports a Burp Suite project's Proxy history into this suite's message store.
 *
 * <p>This is an extension, not part of the core: the file format is proprietary
 * and reverse engineered, so it stays in a jar the user chooses to load.
 *
 * <p>Every exchange is recorded with the tool name {@code burp}, so traffic that
 * came from a project file stays distinguishable from traffic this suite
 * captured itself, and it is put in the site map too, so the Target tree shows
 * what was imported. The bytes are the ones Burp stored: nothing is
 * re-serialised, and a malformed request in the original stays malformed.
 *
 * <p>The exchange's host, port and TLS flag come from the service Burp recorded
 * with the item, so an https exchange on a port other than 443 keeps https.
 * Only when an item carries no readable service does the Host header stand in.
 */
public final class BurpImportTool implements ToolModule {

    /** History label carried by imported entries. */
    public static final String HISTORY_LABEL = "burp";

    private SuiteContext ctx;

    // Built once, in tabs()/menus(), before anything is on screen.
    private JPanel panel;
    private JTextArea log;
    private JLabel status;

    @Override public String name() { return "burp import"; }

    @Override public void init(SuiteContext ctx) { this.ctx = ctx; }

    @Override public Tab[] tabs() {
        return new Tab[] { new Tab("import", panel()) };
    }

    @Override public JMenu[] menus() {
        JMenu menu = new JMenu("Burp import");
        JMenuItem open = new JMenuItem("Import a project file...");
        open.addActionListener(this::chooseAndImport);
        menu.add(open);
        return new JMenu[] { menu };
    }

    // ------------------------------------------------------------------ the tab

    private JPanel panel() {
        if (panel != null) return panel;

        log = new JTextArea();
        log.setEditable(false);
        log.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        log.setLineWrap(false);

        status = new JLabel("No project imported in this session.");

        JButton choose = new JButton("Import project file...");
        choose.addActionListener(this::chooseAndImport);

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        top.add(choose);
        top.add(status);

        JScrollPane scroll = new JScrollPane(log);
        scroll.setBorder(BorderFactory.createEmptyBorder(0, 8, 8, 8));
        scroll.setPreferredSize(new Dimension(700, 400));

        panel = new JPanel(new BorderLayout());
        panel.add(top, BorderLayout.NORTH);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private void chooseAndImport(ActionEvent ignored) {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Import a project file's Proxy history");
        fc.setFileSelectionMode(JFileChooser.FILES_ONLY);
        if (fc.showOpenDialog(panel) != JFileChooser.APPROVE_OPTION) return;
        File chosen = fc.getSelectedFile();
        if (chosen != null) importOnAWorker(chosen);
    }

    /** The file is read on a worker thread: a multi-gigabyte project must not block the window. */
    private void importOnAWorker(File file) {
        say("Reading " + file.getName() + " (" + file.length() + " bytes)...");
        new SwingWorker<Integer, String>() {
            @Override protected Integer doInBackground() throws Exception {
                return importProject(file.toPath(), this::publish);
            }

            @Override protected void process(java.util.List<String> lines) {
                for (String line : lines) say(line);
            }

            @Override protected void done() {
                try {
                    int count = get();
                    say("Done: " + count + " request/response pairs in the history under \"" + HISTORY_LABEL + "\".");
                    status.setText(count + " pairs imported from " + file.getName() + ".");
                } catch (Exception e) {
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    say("Failed: " + cause);
                    status.setText("Could not import " + file.getName() + ".");
                }
            }
        }.execute();
    }

    private void say(String line) {
        SwingUtilities.invokeLater(() -> {
            log.append(line + "\n");
            log.setCaretPosition(log.getDocument().getLength());
        });
    }

    // ------------------------------------------------------------- the import

    /**
     * Record every Proxy history exchange in {@code file}. Returns how many
     * entries were added. The reader streams, so the whole project is never held
     * in memory: the store already offloads bodies as they arrive.
     */
    public int importProject(Path file, Consumer<String> note) throws Exception {
        if (ctx == null) throw new IllegalStateException("init was not called");
        int[] added = {0};
        BurpProjectReader.Info info;
        BurpProjectReader.Stats stats;
        try (BurpProjectReader reader = BurpProjectReader.open(file)) {
            info = reader.info();
            note.accept("Project \"" + info.projectName() + "\", schema " + info.schemaCurrent()
                    + ", " + info.fileSize() + " bytes.");
            stats = reader.stream(exchange -> {
                HttpMessage request = new HttpMessage(exchange.request());
                HttpService service = serviceOf(exchange, request);
                LogEntry entry = ctx.record(HISTORY_LABEL, service, request);
                if (exchange.response().length > 0) entry.setResponse(new HttpMessage(exchange.response()));
                ctx.siteMapChanged(entry);
                added[0]++;
            });
        }
        if (stats.streamed() > 0) {
            note.accept(stats.streamed() + " exchange(s) had a streamed response, stored without response bytes.");
        }
        note.accept(stats.entries() + " exchanges read, " + stats.withResponse() + " with response bytes.");
        return added[0];
    }

    /**
     * The service Burp recorded for the exchange; the Host header only when the
     * item had none. Reading it rather than deriving it keeps an https exchange
     * on a non-443 port (8443, say) marked as https.
     */
    public static HttpService serviceOf(BurpProjectReader.Exchange exchange, HttpMessage request) {
        BurpProjectReader.Service svc = exchange.service();
        if (svc != null) return new HttpService(svc.host(), svc.port(), svc.secure());
        return serviceFromHostHeader(request);
    }

    /** Host and port come from the Host header; the scheme is inferred from the port. */
    public static HttpService serviceFromHostHeader(HttpMessage request) {
        String hostHeader = request.header("Host");
        if (hostHeader == null || hostHeader.isBlank()) {
            String target = request.path() == null ? "" : request.path();
            if (target.startsWith("http://") || target.startsWith("https://")) {
                HttpService parsed = HttpService.parse(target);
                if (parsed != null) return parsed;
            }
            return new HttpService("", 0, false);
        }
        String host = hostHeader.trim();
        int port = -1;
        // Bracketed IPv6 literal: [::1]:8080
        int close = host.lastIndexOf(']');
        int colon = host.lastIndexOf(':');
        if (colon > close && colon > -1) {
            String tail = host.substring(colon + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                port = Integer.parseInt(tail);
                host = host.substring(0, colon);
            }
        }
        if (port < 0) port = 443;
        return new HttpService(host, port, port == 443);
    }
}
