// GhidraScript to dump binary analysis facts as JSON
// Run via: analyzeHeadless ... -postScript GhidraDump.java <out_dir>

import com.google.gson.*;
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.data.*;
import ghidra.program.model.mem.MemAccessException;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public class GhidraDump extends GhidraScript {
    private Gson gson = new GsonBuilder().setPrettyPrinting().create();
    private DecompInterface decompiler;
    private PrintWriter funcWriter;
    private String outDir;

    @Override
    protected void run() throws Exception {
        outDir = getScriptArgs()[0];
        new File(outDir).mkdirs();

        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        // Write program metadata
        writeProgram();

        // Write functions
        writeFunctions();

        // Write other facts
        writeStrings();
        writeImports();
        writeExports();

        // Completion marker
        JsonObject done = new JsonObject();
        done.addProperty("ok", true);
        done.addProperty("functions", currentProgram.getFunctionManager().getFunctionCount());
        done.addProperty("elapsed_s", 0);
        Files.write(Paths.get(outDir, "done.json"), gson.toJson(done).getBytes());

        decompiler.closeProgram();
    }

    private void writeProgram() throws Exception {
        JsonObject prog = new JsonObject();
        prog.addProperty("name", currentProgram.getName());
        prog.addProperty("language", currentProgram.getLanguage().getLanguageID().getIdAsString());
        prog.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
        prog.addProperty("image_base", toHex(currentProgram.getImageBase().getOffset()));
        prog.addProperty("endian", currentProgram.getLanguage().isBigEndian() ? "be" : "le");
        prog.addProperty("pointer_size", currentProgram.getDefaultPointerSize());

        Files.write(Paths.get(outDir, "program.json"), gson.toJson(prog).getBytes());
    }

    private void writeFunctions() throws Exception {
        funcWriter = new PrintWriter(new FileWriter(new File(outDir, "functions.jsonl")));

        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function func : fm.getFunctions(true)) {
            JsonObject fo = funcToJson(func);
            funcWriter.println(gson.toJson(fo));
        }

        funcWriter.close();
    }

    private JsonObject funcToJson(Function func) throws Exception {
        JsonObject fo = new JsonObject();
        fo.addProperty("addr", toHex(func.getEntryPoint().getOffset()));
        fo.addProperty("name", func.getName());
        fo.addProperty("size", func.getBody().getNumAddresses());
        fo.addProperty("is_external", func.isExternal());

        // Decompile
        DecompileResults dr = decompiler.decompileFunction(func, 60, monitor);
        if (dr != null && dr.decompileCompleted()) {
            HighFunction hf = dr.getHighFunction();
            fo.addProperty("decomp", hf.getC());

            // Calls
            JsonArray calls = new JsonArray();
            // ... extract from hf.getPcodeOps() ...
            fo.add("calls", calls);
        } else {
            fo.addProperty("decomp", null);
            fo.addProperty("decomp_error", "timeout");
        }

        // Variables
        JsonArray vars = new JsonArray();
        // ... extract from function's variables ...
        fo.add("vars", vars);

        return fo;
    }

    private void writeStrings() throws Exception {
        JsonArray strs = new JsonArray();
        // Extract string data
        Files.write(Paths.get(outDir, "strings.json"), gson.toJson(strs).getBytes());
    }

    private void writeImports() throws Exception {
        JsonArray imps = new JsonArray();
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol sym : st.getExternalSymbols()) {
            JsonObject imp = new JsonObject();
            imp.addProperty("name", sym.getName());
            imp.addProperty("addr", toHex(sym.getAddress().getOffset()));
            imps.add(imp);
        }
        Files.write(Paths.get(outDir, "imports.json"), gson.toJson(imps).getBytes());
    }

    private void writeExports() throws Exception {
        JsonArray exps = new JsonArray();
        // Extract exported symbols
        Files.write(Paths.get(outDir, "exports.json"), gson.toJson(exps).getBytes());
    }

    private String toHex(long addr) {
        return "0x" + Long.toHexString(addr).toLowerCase();
    }
}
