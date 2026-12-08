// Targeted final recovery. Never replace good prior records or treat normalized IR as C.
// @category Growtopia
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.nio.file.*;
import java.util.*;

public class FinalRecovery extends GhidraScript {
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
    private static void write(Path p, String s) throws Exception {
        Files.createDirectories(p.getParent());
        Path tmp = Files.createTempFile(p.getParent(), ".pending-", ".tmp");
        try {
            Files.writeString(tmp,s);
            Files.move(tmp,p,StandardCopyOption.REPLACE_EXISTING);
        } finally { Files.deleteIfExists(tmp); }
    }
    private boolean attempt(Function f, Path out, String label, String style, boolean tree,
                            boolean readonly, boolean unreachable, boolean simplify, boolean promote,
                            Path success, Path failure) throws Exception {
        DecompInterface d = new DecompInterface();
        try {
            DecompileOptions opt = new DecompileOptions();
            opt.setMaxPayloadMBytes(512);
            opt.setMaxInstructions(1000000);
            opt.setRespectReadOnly(readonly);
            opt.setEliminateUnreachable(unreachable);
            opt.setSimplifyDoublePrecision(simplify);
            d.setOptions(opt);
            d.toggleSyntaxTree(tree);
            d.toggleCCode(true);
            d.setSimplificationStyle(style);
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("Decompiler init failed");
            DecompileResults r = d.decompileFunction(f,900,monitor);
            monitor.checkCancelled();
            String c = r.getDecompiledFunction() == null ? null : r.getDecompiledFunction().getC();
            boolean usable = r.decompileCompleted() && c != null && !c.isBlank() && !c.contains("halt_baddata()");
            String row = "{\"address\":"+q(f.getEntryPoint().toString())+
              ",\"name\":"+q(f.getName(true))+",\"body_address_count\":"+f.getBody().getNumAddresses()+
              ",\"status\":"+q(usable && promote ? "ok" : "diagnostic")+
              ",\"method\":"+q(label)+",\"pseudocode\":"+q(c)+",\"error\":"+q(r.getErrorMessage())+"}\n";
            write(out.resolve(label+".json"),row);
            if (tree && r.getHighFunction()!=null) {
                StringBuilder ops = new StringBuilder();
                Iterator<PcodeOpAST> it=r.getHighFunction().getPcodeOps();
                while(it.hasNext()) { PcodeOpAST op=it.next(); ops.append(op.getSeqnum()).append('\t').append(op).append('\n'); }
                write(out.resolve(label+".high-pcode.txt"),ops.toString());
            }
            println(f.getEntryPoint()+" "+label+" usable="+usable+" error="+r.getErrorMessage());
            if (usable && promote) {
                write(success,row);
                Files.deleteIfExists(failure);
                return true;
            }
            return false;
        } catch(Exception e) {
            monitor.checkCancelled();
            write(out.resolve(label+".exception.txt"),e.toString());
            println(label+": "+e);
            return false;
        } finally { d.dispose(); }
    }
    @Override public void run() throws Exception {
        Path root=Paths.get(getScriptArgs()[0]).toAbsolutePath();
        String identity="sha256="+currentProgram.getExecutableSHA256()+"\nghidra="+Application.getApplicationVersion()+"\nimageBase="+currentProgram.getImageBase()+"\n";
        if (!identity.equals(Files.readString(root.resolve("manifest.txt")))) throw new IllegalStateException("Input mismatch");
        Set<String> plan=new HashSet<>(Files.readAllLines(root.resolve("planned-addresses.txt")));
        Set<String> current=new HashSet<>();
        FunctionIterator all=currentProgram.getFunctionManager().getFunctions(true);
        while(all.hasNext()) { Function f=all.next(); if(!f.isExternal()) current.add(f.getEntryPoint().toString()); }
        if(!current.equals(plan)) throw new IllegalStateException("Analyzed addresses changed");
        // Export exact disjoint ranges before any slow recovery attempts.
        // A body byte count alone does not establish coverage of an ELF symbol.
        Path rangeFile=root.getParent().resolve("function-ranges.tsv");
        Path pending=Files.createTempFile(rangeFile.getParent(),".ranges-",".tmp");
        try {
            try (java.io.BufferedWriter writer=Files.newBufferedWriter(pending)) {
                writer.write("entry\tstart\tend_exclusive\n");
                FunctionIterator rangeFunctions=currentProgram.getFunctionManager().getFunctions(true);
                while(rangeFunctions.hasNext()) {
                    monitor.checkCancelled();
                    Function fn=rangeFunctions.next();
                    if(fn.isExternal()) continue;
                    AddressRangeIterator ri=fn.getBody().getAddressRanges();
                    while(ri.hasNext()) {
                        AddressRange range=ri.next();
                        writer.write(fn.getEntryPoint()+"\t"+range.getMinAddress()+"\t"+
                            Long.toUnsignedString(range.getMaxAddress().getOffset()+1,16)+"\n");
                    }
                }
            }
            Files.move(pending,rangeFile,StandardCopyOption.REPLACE_EXISTING);
        } finally { Files.deleteIfExists(pending); }
        println("Exact function ranges exported: "+rangeFile);
        for (String key : new String[]{"00c9d044","01831e18"}) {
            monitor.checkCancelled();
            String group=key.substring(0,key.length()-3);
            Path success=root.resolve("ok").resolve(group).resolve(key+".jsonl");
            Path failure=root.resolve("failed").resolve(group).resolve(key+".jsonl");
            if(Files.exists(success) || !Files.exists(failure)) throw new IllegalStateException("Unexpected checkpoint for "+key);
            Path out=root.resolve("final-recovery").resolve(key);
            write(out.resolve("prior-failure.json"),Files.readString(failure));
            Function f=currentProgram.getFunctionManager().getFunctionAt(toAddr(Long.parseUnsignedLong(key,16)));
            if(f==null) throw new IllegalStateException("Function missing: "+key);
            AddressSetView body=f.getBody();
            StringBuilder evidence=new StringBuilder("Function body: "+body+"\n");
            AddressRangeIterator ranges=body.getAddressRanges();
            while(ranges.hasNext()) evidence.append(ranges.next()).append('\n');
            write(out.resolve("body-ranges.txt"),evidence.toString());
            StringBuilder raw=new StringBuilder();
            InstructionIterator instructions=currentProgram.getListing().getInstructions(body,true);
            while(instructions.hasNext()) {
                monitor.checkCancelled();
                Instruction i=instructions.next();
                raw.append(i.getAddress()).append('\t').append(i).append('\n');
                for(PcodeOp op:i.getPcode()) raw.append("  ").append(op).append('\n');
            }
            write(out.resolve("raw-pcode.txt"),raw.toString());
            // C-only mode avoids high-function serialization and varnode hash generation.
            boolean ok=attempt(f,out,"c-only-large-buffer","decompile",false,true,true,true,true,success,failure);
            if(!ok) ok=attempt(f,out,"c-only-conservative","decompile",false,false,false,false,true,success,failure);
            if(!ok) ok=attempt(f,out,"tree-conservative","decompile",true,false,false,false,true,success,failure);
            if(!ok) attempt(f,out,"normalize-ir","normalize",true,false,false,false,false,success,failure);
            println("Final recovery "+key+" exported="+ok+" (body range still requires semantic review)");
        }
    }
}
