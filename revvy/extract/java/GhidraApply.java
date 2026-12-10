// GhidraApply.java — write verified names back to Ghidra project
//
// Usage (analyzeHeadless postScript):
//   GhidraApply.java <renames_json> <work_dir>
//
// renames_json: {"0x1000": {"function_name": "read_input", "params": {...}, "locals": {...}}}
// Writes apply_done.json: {"ok": true, "renamed": N, "skipped": N, "collisions": [...]}
//
// See docs/7-output.md naming section B.

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;

import java.io.FileWriter;
import java.io.FileReader;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class GhidraApply extends GhidraScript {

    @SuppressWarnings("unchecked")
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: GhidraApply.java <renames.json> <work_dir>");
            return;
        }

        String renamesPath = args[0];
        String workDir = args[1];
        String donePath = workDir + "/apply_done.json";

        // Load renames
        Gson gson = new Gson();
        Type mapType = new TypeToken<Map<String, Map<String, Object>>>(){}.getType();
        Map<String, Map<String, Object>> renames;

        try (FileReader reader = new FileReader(renamesPath)) {
            renames = gson.fromJson(reader, mapType);
        } catch (Exception e) {
            writeResult(donePath, false, 0, 0, new ArrayList<>(), e.getMessage());
            return;
        }

        Program program = currentProgram;
        if (program == null) {
            writeResult(donePath, false, 0, 0, new ArrayList<>(), "no current program");
            return;
        }

        int renamed = 0;
        int skipped = 0;
        List<String> collisions = new ArrayList<>();

        int txId = program.startTransaction("revvy name apply");
        try {
            FunctionIterator funcs = program.getListing().getFunctions(true);
            while (funcs.hasNext()) {
                Function fn = funcs.next();
                String addr = "0x" + fn.getEntryPoint().getOffset();
                // Also try canonicalized form
                String addrCanon = canonAddr(fn.getEntryPoint());

                Map<String, Object> renameEntry = renames.get(addr);
                if (renameEntry == null) renameEntry = renames.get(addrCanon);
                if (renameEntry == null) continue;

                // Rename function
                String newFnName = (String) renameEntry.get("function_name");
                if (newFnName != null && !newFnName.isEmpty()) {
                    try {
                        String existing = fn.getName();
                        if (!existing.equals(newFnName)) {
                            fn.setName(newFnName, SourceType.USER_DEFINED);
                            renamed++;
                        }
                    } catch (Exception e) {
                        collisions.add(addrCanon + ":" + newFnName + ":" + e.getMessage());
                        skipped++;
                    }
                }

                // Rename parameters
                Object paramsObj = renameEntry.get("params");
                if (paramsObj instanceof Map) {
                    Map<String, String> params = (Map<String, String>) paramsObj;
                    for (Variable param : fn.getParameters()) {
                        String newName = params.get(param.getName());
                        if (newName != null && !newName.isEmpty()) {
                            try {
                                param.setName(newName, SourceType.USER_DEFINED);
                                renamed++;
                            } catch (Exception e) {
                                skipped++;
                            }
                        }
                    }
                }

                // Rename locals
                Object localsObj = renameEntry.get("locals");
                if (localsObj instanceof Map) {
                    Map<String, String> locals = (Map<String, String>) localsObj;
                    for (Variable local : fn.getLocalVariables()) {
                        String newName = locals.get(local.getName());
                        if (newName != null && !newName.isEmpty()) {
                            try {
                                local.setName(newName, SourceType.USER_DEFINED);
                                renamed++;
                            } catch (Exception e) {
                                skipped++;
                            }
                        }
                    }
                }
            }
            program.endTransaction(txId, true);
        } catch (Exception e) {
            program.endTransaction(txId, false);
            writeResult(donePath, false, renamed, skipped, collisions, e.getMessage());
            return;
        }

        writeResult(donePath, true, renamed, skipped, collisions, null);
        println("GhidraApply: renamed=" + renamed + " skipped=" + skipped);
    }

    private String canonAddr(Address addr) {
        long offset = addr.getOffset();
        String hex = Long.toHexString(offset);
        // Strip leading zeros
        while (hex.startsWith("0") && hex.length() > 1) {
            hex = hex.substring(1);
        }
        return "0x" + hex;
    }

    private void writeResult(String path, boolean ok, int renamed, int skipped,
                              List<String> collisions, String error) throws Exception {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", ok);
        result.put("renamed", renamed);
        result.put("skipped", skipped);
        result.put("collisions", collisions);
        if (error != null) result.put("error", error);

        Gson gson = new Gson();
        try (FileWriter writer = new FileWriter(path)) {
            gson.toJson(result, writer);
        }
    }
}
