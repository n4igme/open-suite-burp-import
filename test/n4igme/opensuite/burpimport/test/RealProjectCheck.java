package n4igme.opensuite.burpimport.test;

import n4igme.opensuite.burpimport.BurpImportTool;
import n4igme.opensuite.burpimport.BurpProjectReader;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;

import java.nio.file.Path;

/**
 * Imports a real project file through the extension and prints counts only.
 *
 * <p>Deliberately quiet about the traffic: an engagement's hosts and paths are
 * the client's, so this reports schema, sizes and counts, never a request.
 */
public final class RealProjectCheck {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.out.println("usage: RealProjectCheck <file.burp>");
            System.exit(2);
        }
        Path file = Path.of(args[0]);

        try (BurpProjectReader reader = BurpProjectReader.open(file)) {
            BurpProjectReader.Info info = reader.info();
            System.out.println("file      " + file.getFileName() + " (" + info.fileSize() + " bytes)");
            System.out.println("schema    " + info.schemaFloor() + " -> " + info.schemaCurrent()
                    + ", outer version " + info.outerVersion());
            System.out.println("name      \"" + info.projectName() + "\"");
        }

        SuiteContext ctx = new SuiteContext();
        BurpImportTool tool = new BurpImportTool();
        tool.init(ctx);
        long t0 = System.nanoTime();
        int added = tool.importProject(file, line -> System.out.println("note      " + line));
        long ms = (System.nanoTime() - t0) / 1_000_000;
        System.out.println("imported  " + added + " exchanges into the store in " + ms + " ms");

        int labelled = 0, withResponse = 0;
        long responseBytes = 0;
        for (int i = 0; i < ctx.store().size(); i++) {
            LogEntry e = ctx.store().get(i);
            if (BurpImportTool.HISTORY_LABEL.equals(e.tool())) labelled++;
            if (e.response() != null && e.response().length() > 0) {
                withResponse++;
                responseBytes += e.response().length();
            }
        }
        System.out.println("labelled  " + labelled + " entries as \"" + BurpImportTool.HISTORY_LABEL + "\"");
        System.out.println("responses " + withResponse + " entries carry response bytes, "
                + responseBytes + " bytes in total");
    }
}
