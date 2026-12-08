// Export analyzed internal functions with resumable per-address checkpoints.
// @category Growtopia
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.framework.Application;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

public class ExportFunctions extends GhidraScript {
    private static final String EXPECTED = "594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52";
    private static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 32) b.append(String.format("\\u%04x", (int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static void atomic(Path p, String s) throws Exception {
        Files.createDirectories(p.getParent());
        Path tmp = Files.createTempFile(p.getParent(), ".pending-", ".tmp");
        try {
            Files.write(tmp, s.getBytes(StandardCharsets.UTF_8));
            try { Files.move(tmp, p, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (AtomicMoveNotSupportedException e) { Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING); }
        } finally { Files.deleteIfExists(tmp); }
    }
    private static boolean usable(DecompileResults r) {
        return r != null && r.decompileCompleted() && r.getDecompiledFunction() != null &&
            r.getDecompiledFunction().getC() != null && !r.getDecompiledFunction().getC().isBlank() &&
            !r.getDecompiledFunction().getC().contains("halt_baddata()");
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) throw new IllegalArgumentException("Specify output directory [fixture SHA-256]");
        String expected = args.length == 2 ? args[1] : EXPECTED;
        String hash = currentProgram.getExecutableSHA256();
        if (!expected.equalsIgnoreCase(hash)) throw new IllegalArgumentException("ELF SHA-256 mismatch: " + hash);
        Path root = Paths.get(args[0]).toAbsolutePath();
        Files.createDirectories(root);
        String identity = "sha256=" + hash + "\nghidra=" + Application.getApplicationVersion() +
            "\nimageBase=" + currentProgram.getImageBase() + "\n";
        Path manifest = root.resolve("manifest.txt");
        if (Files.exists(manifest)) {
            if (!identity.equals(new String(Files.readAllBytes(manifest), StandardCharsets.UTF_8)))
                throw new IllegalArgumentException("Output manifest mismatch; choose a new output directory");
        } else atomic(manifest, identity);
        DecompInterface iface = new DecompInterface();
        long done = 0, failed = 0, skipped = 0;
        try {
            if (!iface.openProgram(currentProgram)) throw new IllegalStateException("Decompiler initialization failed");
            StringBuilder plan = new StringBuilder();
            FunctionIterator planned = currentProgram.getFunctionManager().getFunctions(true);
            while (planned.hasNext()) {
                monitor.checkCancelled();
                Function f = planned.next();
                if (!f.isExternal()) plan.append(f.getEntryPoint()).append('\n');
            }
            Path planFile = root.resolve("planned-addresses.txt");
            boolean resuming = Files.exists(planFile);
            if (resuming && !new java.util.HashSet<>(Files.readAllLines(planFile)).equals(
                    new java.util.HashSet<>(java.util.Arrays.asList(plan.toString().split("\n")))))
                throw new IllegalStateException("Analyzed function address set changed; original checkpoint retained");
            if (!resuming) atomic(planFile, plan.toString());
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                monitor.checkCancelled();
                Function f = it.next();
                if (f.isExternal()) continue;
                String key = f.getEntryPoint().toString().replace(':', '_');
                String group = key.length() > 3 ? key.substring(0, key.length()-3) : "000";
                Path success = root.resolve("ok").resolve(group).resolve(key+".jsonl");
                Path failure = root.resolve("failed").resolve(group).resolve(key+".jsonl");
                if (Files.isRegularFile(success)) { skipped++; continue; }
                DecompileResults r;
                String method = "default-60s";
                if (resuming) {
                    // Keep the first-pass records immutable; log each retry separately.
                    DecompInterface retry = new DecompInterface();
                    try {
                        DecompileOptions opt = new DecompileOptions();
                        opt.setMaxPayloadMBytes(100);
                        opt.setMaxInstructions(200000);
                        retry.setOptions(opt);
                        if (!retry.openProgram(currentProgram)) throw new IllegalStateException("Retry initialization failed");
                        method = "fresh-default-300s";
                        r = retry.decompileFunction(f, 300, monitor);
                        monitor.checkCancelled();
                        if (!usable(r)) {
                            atomic(root.resolve("retry").resolve(group).resolve(key+"-default.txt"),
                                String.valueOf(r.getErrorMessage()));
                            opt.setRespectReadOnly(false);
                            retry.setOptions(opt);
                            retry.flushCache();
                            method = "fresh-no-readonly-propagation-300s";
                            r = retry.decompileFunction(f, 300, monitor);
                            monitor.checkCancelled();
                        }
                    } finally { retry.dispose(); }
                } else r = iface.decompileFunction(f, 60, monitor);
                monitor.checkCancelled();
                boolean ok = resuming ? usable(r) : r.decompileCompleted() && r.getDecompiledFunction() != null;
                String row = "{\"address\":" + q(f.getEntryPoint().toString()) +
                    ",\"name\":" + q(f.getName(true)) +
                    ",\"body_address_count\":" + f.getBody().getNumAddresses() +
                    ",\"status\":" + q(ok ? "ok" : "failed") +
                    ",\"method\":" + q(method) +
                    ",\"pseudocode\":" + q(ok ? r.getDecompiledFunction().getC() : null) +
                    ",\"error\":" + q(ok ? null : r.getErrorMessage()) + "}\n";
                if (resuming) {
                    atomic(root.resolve("retry").resolve(group).resolve(key+"-final.json"), row);
                    if (Files.exists(failure)) atomic(root.resolve("first-pass-failed").resolve(group).resolve(key+".json"), Files.readString(failure));
                }
                atomic(ok ? success : failure, row);
                if (ok) { Files.deleteIfExists(failure); done++; } else failed++;
                if ((done+failed)%100 == 0) println("new_ok="+done+" failed="+failed+" skipped="+skipped);
            }
        } finally {
            iface.dispose();
            println("new_ok="+done+" failed="+failed+" skipped="+skipped);
        }
    }
}
