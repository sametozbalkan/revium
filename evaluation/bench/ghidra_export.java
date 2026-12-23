// Read-only Ghidra Headless script to export discovered functions and decompiler C
// for selected virtual addresses on a single ELF binary.
//
// Script arguments:
//   args[0]: path to newline-delimited target file (`<id>\t<hex_va>\t<name>`)
//   args[1]: output JSON path
//   args[2]: "et_dyn" or "et_exec" (controls image-base rebasing back to canonical ELF VA)
//
// Zero external JSON library dependencies (pure JDK + standard Ghidra API).

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ghidra_export extends GhidraScript {

    private static final Pattern GOTO_PATTERN = Pattern.compile("\\bgoto\\b");
    private static final Pattern WARNING_PATTERN = Pattern.compile("/\\*\\s*WARNING:");
    private static final Pattern CALL_PATTERN = Pattern.compile("\\b[A-Za-z_][A-Za-z0-9_]*\\s*\\(");

    private static String jsonStr(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static int countMatches(Pattern p, String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        Matcher m = p.matcher(text);
        int count = 0;
        while (m.find()) {
            count++;
        }
        return count;
    }

    private static int countNonEmptyLines(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (String line : text.split("\n")) {
            if (!line.trim().isEmpty()) {
                count++;
            }
        }
        return count;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                "Expected 3 script args: <targets_tsv> <output_json> <et_dyn|et_exec>"
            );
        }
        String targetsPath = args[0];
        String outputPath = args[1];
        boolean isEtDyn = "et_dyn".equalsIgnoreCase(args[2]);

        long imageBase = currentProgram.getImageBase().getOffset();
        long rebase = isEtDyn ? imageBase : 0L;
        AddressSpace defaultSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();
        FunctionManager fm = currentProgram.getFunctionManager();

        // 1. Collect all discovered non-external functions
        List<Function> funcs = new ArrayList<>();
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (!f.isExternal()) {
                funcs.add(f);
            }
        }
        Collections.sort(funcs, Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));

        // 2. Read requested target addresses
        List<String[]> targets = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(targetsPath, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }
                String[] parts = line.split("\t", 3);
                if (parts.length >= 2) {
                    targets.add(parts);
                }
            }
        }

        // 3. Initialize DecompInterface
        DecompInterface decomp = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decomp.setOptions(options);
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        decomp.setSimplificationStyle("decompile");
        boolean opened = decomp.openProgram(currentProgram);

        StringBuilder json = new StringBuilder(65536);
        json.append("{\n");
        json.append("  \"ghidra_version\": ").append(jsonStr(Application.getApplicationVersion())).append(",\n");
        json.append("  \"ghidra_release\": ").append(jsonStr(Application.getApplicationReleaseName())).append(",\n");
        json.append("  \"program_name\": ").append(jsonStr(currentProgram.getName())).append(",\n");
        json.append("  \"image_base\": ").append(jsonStr("0x" + Long.toHexString(imageBase))).append(",\n");
        json.append("  \"rebase_applied\": ").append(jsonStr("0x" + Long.toHexString(rebase))).append(",\n");
        json.append("  \"decompiler_opened\": ").append(opened).append(",\n");

        // Emit discovered function VAs (both all non-external and non-thunk)
        json.append("  \"discovered_all\": [");
        for (int i = 0; i < funcs.size(); i++) {
            long raw = funcs.get(i).getEntryPoint().getOffset();
            long canonical = raw - rebase;
            if (i > 0) json.append(", ");
            json.append(canonical);
        }
        json.append("],\n");

        json.append("  \"discovered_non_thunk\": [");
        boolean firstNonThunk = true;
        for (Function f : funcs) {
            if (!f.isThunk()) {
                long canonical = f.getEntryPoint().getOffset() - rebase;
                if (!firstNonThunk) json.append(", ");
                json.append(canonical);
                firstNonThunk = false;
            }
        }
        json.append("],\n");

        // 4. Decompile each target VA
        json.append("  \"targets\": [\n");
        for (int i = 0; i < targets.size(); i++) {
            String[] row = targets.get(i);
            String id = row[0];
            String vaHex = row[1];
            String expectedName = row.length >= 3 ? row[2] : "";
            long canonicalVa = Long.parseUnsignedLong(vaHex.startsWith("0x") ? vaHex.substring(2) : vaHex, 16);
            long ghidraVa = canonicalVa + rebase;
            Address addr = defaultSpace.getAddress(ghidraVa);

            Function exactFunc = fm.getFunctionAt(addr);
            Function containingFunc = (exactFunc == null) ? fm.getFunctionContaining(addr) : exactFunc;

            boolean autoDiscovered = exactFunc != null;
            boolean createdOnDemand = false;
            Function targetFunc = exactFunc;

            // Mirror Revium's `--start VA` CLI interface fairly: after recording pure
            // auto-analysis discovery above, if Ghidra's auto-analyzer did not create a
            // function at `addr` (and it isn't already part of a parent function body),
            // disassemble and create a function at `addr` on demand before decompiling.
            if (targetFunc == null && containingFunc == null) {
                try {
                    if (getInstructionAt(addr) == null) {
                        disassemble(addr);
                    }
                    Function created = createFunction(addr, null);
                    if (created != null) {
                        targetFunc = created;
                        createdOnDemand = true;
                    }
                } catch (Exception ignored) {
                    // Fall through to missed_entry if Ghidra cannot form a function here.
                }
            }

            boolean foundExact = targetFunc != null;
            String ghidraName = targetFunc != null ? targetFunc.getName()
                : (containingFunc != null ? containingFunc.getName() : null);
            boolean isThunk = targetFunc != null && targetFunc.isThunk();
            String containingHex = containingFunc != null
                ? ("0x" + Long.toHexString(containingFunc.getEntryPoint().getOffset() - rebase))
                : null;

            String status = "missed_entry";
            boolean decompileOk = false;
            double decompileMs = 0.0;
            String errorMsg = null;
            String cCode = null;
            int lineCount = 0;
            int gotoCount = 0;
            int warningCount = 0;

            Function funcToDecompile = (targetFunc != null) ? targetFunc : containingFunc;
            if (funcToDecompile != null && opened) {
                long t0 = System.nanoTime();
                try {
                    DecompileResults res = decomp.decompileFunction(funcToDecompile, 30, monitor);
                    decompileMs = (System.nanoTime() - t0) / 1_000_000.0;
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        cCode = res.getDecompiledFunction().getC();
                        if (cCode != null) {
                            cCode = cCode.trim();
                        }
                        decompileOk = cCode != null && !cCode.isEmpty();
                        if (targetFunc != null) {
                            status = decompileOk ? "ready" : "empty";
                        } else {
                            status = decompileOk ? "merged_into_parent" : "error";
                            errorMsg = "Ghidra merged this address into parent function at " + containingHex;
                        }
                        lineCount = countNonEmptyLines(cCode);
                        gotoCount = countMatches(GOTO_PATTERN, cCode);
                        warningCount = countMatches(WARNING_PATTERN, cCode);
                        if (res.getErrorMessage() != null && !res.getErrorMessage().trim().isEmpty()) {
                            errorMsg = res.getErrorMessage().trim();
                        }
                    } else {
                        status = "error";
                        errorMsg = (res != null && res.getErrorMessage() != null)
                            ? res.getErrorMessage().trim()
                            : "decompile did not complete";
                    }
                } catch (Exception ex) {
                    decompileMs = (System.nanoTime() - t0) / 1_000_000.0;
                    status = "error";
                    errorMsg = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                }
            }

            json.append("    {\n");
            json.append("      \"id\": ").append(jsonStr(id)).append(",\n");
            json.append("      \"va\": ").append(canonicalVa).append(",\n");
            json.append("      \"va_hex\": ").append(jsonStr(vaHex)).append(",\n");
            json.append("      \"name\": ").append(jsonStr(expectedName)).append(",\n");
            json.append("      \"auto_discovered\": ").append(autoDiscovered).append(",\n");
            json.append("      \"created_on_demand\": ").append(createdOnDemand).append(",\n");
            json.append("      \"found_exact\": ").append(foundExact).append(",\n");
            json.append("      \"containing_va\": ").append(jsonStr(containingHex)).append(",\n");
            json.append("      \"ghidra_name\": ").append(jsonStr(ghidraName)).append(",\n");
            json.append("      \"is_thunk\": ").append(isThunk).append(",\n");
            json.append("      \"status\": ").append(jsonStr(status)).append(",\n");
            json.append("      \"decompile_ok\": ").append(decompileOk).append(",\n");
            json.append("      \"decompile_ms\": ").append(String.format(java.util.Locale.US, "%.2f", decompileMs)).append(",\n");
            json.append("      \"line_count\": ").append(lineCount).append(",\n");
            json.append("      \"goto_count\": ").append(gotoCount).append(",\n");
            json.append("      \"warning_count\": ").append(warningCount).append(",\n");
            json.append("      \"error\": ").append(jsonStr(errorMsg)).append(",\n");
            json.append("      \"c_code\": ").append(jsonStr(cCode)).append("\n");
            json.append("    }").append(i + 1 < targets.size() ? "," : "").append("\n");
        }
        json.append("  ]\n");
        json.append("}\n");

        decomp.dispose();

        try (BufferedWriter bw = new BufferedWriter(new FileWriter(outputPath, StandardCharsets.UTF_8))) {
            bw.write(json.toString());
        }
    }
}
