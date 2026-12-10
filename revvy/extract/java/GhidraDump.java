// GhidraScript: dump all binary facts as JSON for revvy.
// Works with Ghidra 12.2 / Java 27. Uses Gson bundled with Ghidra.
// Args: <out_dir>
//
// Outputs in out_dir/:
//   program.json        — program-level metadata
//   functions.jsonl     — one JSON object per line, one per function
//   strings.json        — all defined string data with xrefs
//   imports.json        — external symbols / imports
//   exports.json        — exported / entry-point symbols
//   done.json           — written last; presence = success

import com.google.gson.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class GhidraDump extends GhidraScript {

    private Gson gson;
    private DecompInterface decompiler;
    private String outDir;
    private long startMs;

    @Override
    protected void run() throws Exception {
        startMs = System.currentTimeMillis();
        gson = new GsonBuilder().disableHtmlEscaping().create();

        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("GhidraDump: missing <out_dir> argument");
            return;
        }
        outDir = args[0];
        Files.createDirectories(Paths.get(outDir));

        // Init decompiler
        decompiler = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        opts.grabFromProgram(currentProgram);
        decompiler.setOptions(opts);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        decompiler.openProgram(currentProgram);

        try {
            recoverMain();
            writeProgram();
            int fnCount = writeFunctions();
            writeStrings();
            writeImports();
            writeExports();
            writeDone(fnCount);
        } finally {
            decompiler.closeProgram();
        }
    }

    // Stripped ELF: entry passes main as a pointer to __libc_start_main, so Ghidra
    // leaves it as a LAB_. Make it a function named main so the callgraph reaches it.
    private void recoverMain() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        if (!getGlobalFunctions("main").isEmpty()) return;
        for (Function fn : fm.getFunctions(true)) {
            String n = fn.getName();
            if (!n.equals("entry") && !n.equals("_start")) continue;
            boolean callsLibcStart = false;
            for (Function callee : fn.getCalledFunctions(monitor)) {
                if (callee.getName().contains("libc_start_main")) callsLibcStart = true;
            }
            if (!callsLibcStart) continue;
            InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
            while (it.hasNext()) {
                Instruction insn = it.next();
                if (insn.getFlowType().isCall()) break;
                for (Reference ref : insn.getReferencesFrom()) {
                    Address to = ref.getToAddress();
                    MemoryBlock blk = currentProgram.getMemory().getBlock(to);
                    if (blk == null || !blk.isExecute()) continue;
                    Function existing = fm.getFunctionAt(to);
                    if (existing == null) {
                        disassemble(to);
                        existing = createFunction(to, "main");
                    } else if (existing.getName().startsWith("FUN_")) {
                        existing.setName("main", SourceType.ANALYSIS);
                    }
                    if (existing != null) {
                        println("GhidraDump: recovered main at " + to);
                        return;
                    }
                }
            }
        }
    }

    // ── program.json ──────────────────────────────────────────────────────────

    private void writeProgram() throws Exception {
        JsonObject p = new JsonObject();
        p.addProperty("name", currentProgram.getName());
        p.addProperty("language", currentProgram.getLanguage().getLanguageID().getIdAsString());
        p.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
        p.addProperty("image_base", toHex(currentProgram.getImageBase().getOffset()));
        p.addProperty("endian", currentProgram.getLanguage().isBigEndian() ? "be" : "le");
        p.addProperty("pointer_size", currentProgram.getDefaultPointerSize());
        p.addProperty("md5", currentProgram.getExecutableMD5());
        p.addProperty("ghidra_version", getGhidraVersion());
        write("program.json", gson.toJson(p));
    }

    // ── functions.jsonl ───────────────────────────────────────────────────────

    private int writeFunctions() throws Exception {
        Path outPath = Paths.get(outDir, "functions.jsonl");
        int count = 0;

        // Build caller map first (addr → list of {at, from})
        Map<Long, List<long[]>> callerMap = buildCallerMap();

        try (BufferedWriter bw = Files.newBufferedWriter(outPath, StandardCharsets.UTF_8)) {
            FunctionManager fm = currentProgram.getFunctionManager();
            for (Function func : fm.getFunctions(true)) {
                try {
                    JsonObject fo = funcToJson(func, callerMap);
                    bw.write(gson.toJson(fo));
                    bw.newLine();
                    count++;
                } catch (Exception e) {
                    // Per-function failure: write minimal error record and continue
                    JsonObject err = new JsonObject();
                    err.addProperty("addr", toHex(func.getEntryPoint().getOffset()));
                    err.addProperty("name", func.getName());
                    err.addProperty("error", e.getMessage());
                    bw.write(gson.toJson(err));
                    bw.newLine();
                }
            }
        }
        return count;
    }

    private Map<Long, List<long[]>> buildCallerMap() {
        // Returns: callee_addr → [{call_site_addr, caller_entry_addr}]
        Map<Long, List<long[]>> map = new HashMap<>();
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function func : fm.getFunctions(true)) {
            long callerEntry = func.getEntryPoint().getOffset();
            Listing listing = currentProgram.getListing();
            InstructionIterator iter = listing.getInstructions(func.getBody(), true);
            while (iter.hasNext()) {
                Instruction insn = iter.next();
                if (insn.getFlowType().isCall()) {
                    for (Address target : insn.getFlows()) {
                        long tgt = target.getOffset();
                        map.computeIfAbsent(tgt, k -> new ArrayList<>())
                           .add(new long[]{insn.getAddress().getOffset(), callerEntry});
                    }
                }
            }
        }
        return map;
    }

    private JsonObject funcToJson(Function func, Map<Long, List<long[]>> callerMap) {
        long entryOff = func.getEntryPoint().getOffset();
        JsonObject fo = new JsonObject();
        fo.addProperty("addr", toHex(entryOff));
        fo.addProperty("name", func.getName());
        fo.addProperty("name_source", func.getSymbol().getSource().toString());
        fo.addProperty("signature", func.getPrototypeString(false, false));
        fo.addProperty("size", func.getBody().getNumAddresses());
        fo.addProperty("is_thunk", func.isThunk());
        fo.addProperty("is_external", func.isExternal());
        fo.addProperty("is_library", isLibrary(func));
        fo.addProperty("library_match", getLibraryMatch(func));

        // Thunk target
        if (func.isThunk()) {
            Function thunked = func.getThunkedFunction(true);
            fo.addProperty("thunk_target", thunked != null ? toHex(thunked.getEntryPoint().getOffset()) : null);
        } else {
            fo.add("thunk_target", JsonNull.INSTANCE);
        }

        // Instruction count
        Listing listing = currentProgram.getListing();
        int nInsns = 0;
        InstructionIterator ii = listing.getInstructions(func.getBody(), true);
        List<JsonArray> disasmList = new ArrayList<>();
        while (ii.hasNext()) {
            Instruction insn = ii.next();
            nInsns++;
            JsonArray row = new JsonArray();
            row.add(toHex(insn.getAddress().getOffset()));
            row.add(insn.getMnemonicString());
            row.add(insn.getDefaultOperandRepresentation(0) != null ?
                    joinOperands(insn) : "");
            disasmList.add(row);
        }
        fo.addProperty("n_instructions", nInsns);

        // Disassembly (capped at 500 for memory)
        JsonArray disasm = new JsonArray();
        int cap = Math.min(disasmList.size(), 500);
        for (int i = 0; i < cap; i++) disasm.add(disasmList.get(i));
        fo.add("disasm", disasm);

        // Calls, string_refs, consts
        JsonArray calls = new JsonArray();
        JsonArray stringRefs = new JsonArray();
        JsonArray consts = new JsonArray();

        ReferenceManager rm = currentProgram.getReferenceManager();
        ii = listing.getInstructions(func.getBody(), true);
        while (ii.hasNext()) {
            Instruction insn = ii.next();
            long insnOff = insn.getAddress().getOffset();

            // Call edges
            if (insn.getFlowType().isCall()) {
                Address[] flows = insn.getFlows();
                if (flows != null && flows.length > 0) {
                    for (Address tgt : flows) {
                        JsonObject call = new JsonObject();
                        call.addProperty("at", toHex(insnOff));
                        call.addProperty("kind", "direct");
                        call.addProperty("target", toHex(tgt.getOffset()));
                        Function callee = currentProgram.getFunctionManager().getFunctionAt(tgt);
                        call.addProperty("target_name", callee != null ? callee.getName() : "");
                        calls.add(call);
                    }
                } else {
                    // Indirect (computed) call
                    JsonObject call = new JsonObject();
                    call.addProperty("at", toHex(insnOff));
                    call.addProperty("kind", "indirect");
                    call.add("target", JsonNull.INSTANCE);
                    call.addProperty("target_name", "");
                    calls.add(call);
                }
            }

            // Address-taken refs (function pointers)
            for (Reference ref : rm.getReferencesFrom(insn.getAddress())) {
                if (!ref.getReferenceType().isData() && !ref.getReferenceType().isCall()) continue;
                Address refTo = ref.getToAddress();
                Function refFunc = currentProgram.getFunctionManager().getFunctionAt(refTo);
                if (refFunc != null && !ref.getReferenceType().isCall()) {
                    JsonObject call = new JsonObject();
                    call.addProperty("at", toHex(insnOff));
                    call.addProperty("kind", "ref");
                    call.addProperty("target", toHex(refTo.getOffset()));
                    call.addProperty("target_name", refFunc.getName());
                    calls.add(call);
                }
                // String refs
                Data d = listing.getDataAt(refTo);
                if (d != null && d.hasStringValue()) {
                    JsonObject sr = new JsonObject();
                    sr.addProperty("at", toHex(insnOff));
                    sr.addProperty("str_addr", toHex(refTo.getOffset()));
                    stringRefs.add(sr);
                }
            }

            // Scalar constants (operands >= 0x10)
            for (int op = 0; op < insn.getNumOperands(); op++) {
                Object[] objs = insn.getOpObjects(op);
                if (objs == null) continue;
                for (Object obj : objs) {
                    if (obj instanceof Scalar) {
                        long val = ((Scalar) obj).getUnsignedValue();
                        if (val >= 0x10) {
                            JsonObject c = new JsonObject();
                            c.addProperty("at", toHex(insnOff));
                            c.addProperty("value", toHex(val));
                            consts.add(c);
                        }
                    }
                }
            }
        }
        fo.add("calls", calls);
        fo.add("string_refs", stringRefs);
        fo.add("consts", consts);

        // Callers (from pre-built map)
        JsonArray callers = new JsonArray();
        List<long[]> callerList = callerMap.getOrDefault(entryOff, Collections.emptyList());
        for (long[] pair : callerList) {
            JsonObject cr = new JsonObject();
            cr.addProperty("at", toHex(pair[0]));
            cr.addProperty("from", toHex(pair[1]));
            callers.add(cr);
        }
        fo.add("callers", callers);

        // Variables (from decompiler high function)
        JsonArray vars = new JsonArray();
        int decompTimeout = 60;
        DecompileResults dr = decompiler.decompileFunction(func, decompTimeout, monitor);
        String decomp = null;
        String decompError = null;

        if (dr != null && dr.decompileCompleted()) {
            HighFunction hf = dr.getHighFunction();
            if (hf != null) {
                decomp = dr.getDecompiledFunction() != null ? dr.getDecompiledFunction().getC() : null;

                // Extract variables
                try {
                    LocalSymbolMap lsm = hf.getLocalSymbolMap();
                    Iterator<HighSymbol> symIter = lsm.getSymbols();
                    while (symIter.hasNext()) {
                        HighSymbol sym = symIter.next();
                        JsonObject v = new JsonObject();
                        v.addProperty("name", sym.getName());
                        v.addProperty("kind", sym.isParameter() ? "param" : "local");
                        v.addProperty("type", sym.getDataType().getName());
                        v.addProperty("storage", sym.getStorage().toString());
                        if (sym.isParameter()) {
                            v.addProperty("index", sym.getCategoryIndex());
                        }
                        vars.add(v);
                    }
                } catch (Exception e) {
                    // vars extraction failure is non-fatal
                }
            }
        } else {
            decompError = dr != null ? dr.getErrorMessage() : "timeout";
        }

        fo.addProperty("decomp", decomp);
        fo.addProperty("decomp_error", decompError);
        fo.add("vars", vars);

        return fo;
    }

    // ── strings.json ─────────────────────────────────────────────────────────

    private void writeStrings() throws Exception {
        JsonArray arr = new JsonArray();
        Listing listing = currentProgram.getListing();
        DataIterator di = listing.getDefinedData(true);
        ReferenceManager rm = currentProgram.getReferenceManager();

        while (di.hasNext()) {
            Data d = di.next();
            if (!d.hasStringValue()) continue;
            String val = "";
            try { val = (String) d.getValue(); } catch (Exception e) { continue; }
            if (val == null || val.isEmpty()) continue;

            String enc = "ascii";
            DataType dt = d.getDataType();
            if (dt.getName().contains("Unicode") || dt.getName().contains("unicode")) enc = "utf-16";
            else if (dt.getName().contains("UTF8") || dt.getName().contains("utf8")) enc = "utf-8";

            JsonArray xrefs = new JsonArray();
            for (Reference ref : rm.getReferencesTo(d.getAddress())) {
                xrefs.add(toHex(ref.getFromAddress().getOffset()));
            }

            JsonObject s = new JsonObject();
            s.addProperty("addr", toHex(d.getAddress().getOffset()));
            s.addProperty("value", val);
            s.addProperty("encoding", enc);
            s.add("xrefs", xrefs);
            arr.add(s);
        }
        write("strings.json", gson.toJson(arr));
    }

    // ── imports.json ─────────────────────────────────────────────────────────

    private void writeImports() throws Exception {
        JsonArray arr = new JsonArray();
        SymbolTable st = currentProgram.getSymbolTable();
        ExternalManager em = currentProgram.getExternalManager();
        FunctionManager fm = currentProgram.getFunctionManager();

        // Collect external functions
        List<ExternalLocation> extLocs = new ArrayList<>();
        for (String libName : em.getExternalLibraryNames()) {
            ExternalLocationIterator it = em.getExternalLocations(libName);
            while (it.hasNext()) extLocs.add(it.next());
        }
        for (ExternalLocation el : extLocs) {
            JsonObject imp = new JsonObject();
            imp.addProperty("name", el.getLabel());
            String lib = el.getLibraryName();
            imp.addProperty("lib", lib != null ? lib : "");
            Address extAddr = el.getExternalSpaceAddress();
            imp.addProperty("addr", extAddr != null ? toHex(extAddr.getOffset()) : "");

            // Find thunk addresses
            JsonArray thunks = new JsonArray();
            Symbol sym = el.getSymbol();
            if (sym != null) {
                for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(sym.getAddress())) {
                    Function caller = fm.getFunctionAt(ref.getFromAddress());
                    if (caller != null && caller.isThunk()) {
                        thunks.add(toHex(caller.getEntryPoint().getOffset()));
                    }
                }
            }
            imp.add("thunks", thunks);
            arr.add(imp);
        }
        write("imports.json", gson.toJson(arr));
    }

    // ── exports.json ─────────────────────────────────────────────────────────

    private void writeExports() throws Exception {
        JsonArray arr = new JsonArray();
        SymbolTable st = currentProgram.getSymbolTable();

        for (Symbol sym : st.getAllSymbols(true)) {
            if (!sym.isExternalEntryPoint()) continue;
            JsonObject e = new JsonObject();
            e.addProperty("name", sym.getName());
            e.addProperty("addr", toHex(sym.getAddress().getOffset()));
            e.addProperty("kind", sym.getSymbolType().toString());
            arr.add(e);
        }
        write("exports.json", gson.toJson(arr));
    }

    // ── done.json ─────────────────────────────────────────────────────────────

    private void writeDone(int fnCount) throws Exception {
        JsonObject done = new JsonObject();
        done.addProperty("ok", true);
        done.addProperty("functions", fnCount);
        done.addProperty("elapsed_s", (System.currentTimeMillis() - startMs) / 1000.0);
        write("done.json", gson.toJson(done));
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private void write(String name, String content) throws Exception {
        Path p = Paths.get(outDir, name);
        Path tmp = Paths.get(outDir, name + ".tmp");
        Files.write(tmp, content.getBytes(StandardCharsets.UTF_8));
        Files.move(tmp, p, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                   java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    private static String toHex(long addr) {
        return "0x" + Long.toHexString(addr);
    }

    private boolean isLibrary(Function func) {
        if (func.isExternal()) return true;
        // Check for FID / analysis tags
        String src = func.getSymbol().getSource().toString();
        if ("IMPORTED".equals(src)) return true;
        // Name-based heuristic for common namespaces
        String name = func.getName();
        return name.startsWith("std::") || name.startsWith("__gnu_cxx::") ||
               name.startsWith("boost::") || name.startsWith("core::") ||
               name.startsWith("alloc::");
    }

    private String getLibraryMatch(Function func) {
        // Check for Function ID bookmark
        ghidra.program.model.listing.BookmarkManager bm = currentProgram.getBookmarkManager();
        for (ghidra.program.model.listing.Bookmark b : bm.getBookmarks(func.getEntryPoint())) {
            if ("Analysis".equals(b.getTypeString()) && b.getComment() != null &&
                b.getComment().contains("Function ID")) {
                return b.getComment();
            }
        }
        return null;
    }

    private String joinOperands(Instruction insn) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < insn.getNumOperands(); i++) {
            if (i > 0) sb.append(", ");
            String rep = insn.getDefaultOperandRepresentation(i);
            if (rep != null) sb.append(rep);
        }
        return sb.toString();
    }

}
