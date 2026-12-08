// Experimental unwind-backed body reconstruction, isolated from the baseline export.
// @category Growtopia
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.util.*;

public class RecoverRanges extends GhidraScript {
    private Address addr(String s) {return toAddr(Long.parseUnsignedLong(s,16));}
    private void save(Path p,String s)throws Exception{
        Files.createDirectories(p.getParent());
        Path tmp=Files.createTempFile(p.getParent(),".pending-",".tmp");
        try{Files.writeString(tmp,s);Files.move(tmp,p,StandardCopyOption.REPLACE_EXISTING);}
        finally{Files.deleteIfExists(tmp);}
    }
    private String clean(String s){return s==null?"":s.replace('\t',' ').replace('\n',' ').replace('\r',' ');}
    @Override public void run()throws Exception{
        Path root=Paths.get(getScriptArgs()[0]).toAbsolutePath();
        if(!"594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52".equalsIgnoreCase(currentProgram.getExecutableSHA256()) ||
           currentProgram.getImageBase().getOffset()!=0x100000L)throw new IllegalStateException("ELF mismatch");
        Path out=root.resolve("range-recovery");Files.createDirectories(out);
        List<String> candidates=Files.readAllLines(root.resolve("boundary-candidates.tsv"));
        Map<String,List<String[]>> jumps=new HashMap<>();
        for(String line:Files.readAllLines(root.resolve("verified-jump-targets.tsv")).subList(1,1790)){
            String[] r=line.split("\t");jumps.computeIfAbsent(r[0],x->new ArrayList<>()).add(r);
        }
        long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.MINUTES.toNanos(230);
        FunctionManager fm=currentProgram.getFunctionManager();
        Listing listing=currentProgram.getListing();
        // Baseline functions remain untouched on disk. Candidate output is never promoted automatically.
        DecompileOptions options=new DecompileOptions();
        options.setMaxPayloadMBytes(512);options.setMaxInstructions(1000000);
        options.setRespectReadOnly(false);options.setEliminateUnreachable(false);
        int attempted=0;
        try(java.io.BufferedWriter log=Files.newBufferedWriter(out.resolve("attempts.tsv"))){
            log.write("entry\told_body_bytes\tcandidate_body_bytes\tfde_bytes\tstatus\terror\n");log.flush();
            for(int n=1;n<candidates.size();n++){
                monitor.checkCancelled();
                String[] r=candidates.get(n).split("\t");
                if(System.nanoTime()>=deadline){println("Candidate time budget reached; remaining entries are unattempted");break;}
                String key=r[0];Address start=addr(key),end=addr(r[1]).subtract(1);
                AddressSet region=new AddressSet(start,end);
                long oldSize=0,newSize=0;String state="not_started",error="";
                Function f=fm.getFunctionAt(start);
                AddressSet old=null;
                DecompInterface d=null;
                try{
                    if(f==null){state="entry_missing";continue;}
                    old=new AddressSet(f.getBody());oldSize=old.getNumAddresses();
                    if(!region.contains(old)){state="body_outside_fde";continue;}
                    Iterator<Function> others=fm.getFunctionsOverlapping(region);
                    boolean overlap=false;
                    while(others.hasNext())if(!others.next().getEntryPoint().equals(start)){overlap=true;break;}
                    if(overlap){state="overlapping_function";continue;}
                    AddressSet missing=region.subtract(old);
                    if(missing.isEmpty()){state="already_assigned";continue;}
                    // The FDE bounds are original compiler metadata. Linear decode is still
                    // a hypothesis: literal pools, unreachable data and exception paths require review.
                    DisassembleCommand cmd=new DisassembleCommand(missing,region,false);
                    cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
                    AddressSet candidate=new AddressSet(old);
                    InstructionIterator it=listing.getInstructions(region,true);
                    while(it.hasNext()){
                        Instruction ins=it.next();
                        if(region.contains(ins.getMinAddress(),ins.getMaxAddress()))candidate.add(ins.getMinAddress(),ins.getMaxAddress());
                    }
                    newSize=candidate.getNumAddresses();
                    if(newSize<=oldSize){state="no_new_instructions";continue;}
                    f.setBody(candidate);
                    // Only independently verified relative jump-table edges, never guessed targets.
                    Set<String> seen=new HashSet<>();
                    for(String[] j:jumps.getOrDefault(key,Collections.emptyList())){
                        if(seen.add(j[3])){
                            Address target=addr(j[3]);
                            if(!candidate.contains(target))throw new IllegalStateException("Verified target not decoded: "+j[3]);
                            currentProgram.getReferenceManager().addMemoryReference(addr(j[1]),target,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED,0);
                        }
                    }
                    // Record exact candidate ranges and newly decoded assembly, regardless of C success.
                    StringBuilder evidence=new StringBuilder("FDE "+region+"\nold "+old+"\ncandidate "+candidate+"\n");
                    InstructionIterator ni=listing.getInstructions(candidate.subtract(old),true);
                    while(ni.hasNext()){Instruction ins=ni.next();evidence.append(ins.getAddress()).append('\t').append(ins).append('\n');}
                    Path dir=out.resolve(key.substring(0,key.length()-3)).resolve(key);
                    save(dir.resolve("range-evidence.txt"),evidence.toString());
                    d=new DecompInterface();d.setOptions(options);d.toggleSyntaxTree(false);
                    if(!d.openProgram(currentProgram))throw new IllegalStateException("Decompiler init failed");
                    int timeout=jumps.containsKey(key)?900:30;
                    DecompileResults result=d.decompileFunction(f,timeout,monitor);
                    monitor.checkCancelled();
                    String code=result.getDecompiledFunction()==null?null:result.getDecompiledFunction().getC();
                    if(result.decompileCompleted() && code!=null && !code.isBlank() && !code.contains("halt_baddata()")){
                        save(dir.resolve("candidate.c"),code);
                        state="candidate_c_exported";
                    }else{state="candidate_c_failed";error=clean(result.getErrorMessage());}
                }catch(Exception ex){monitor.checkCancelled();state="exception";error=clean(ex.toString());}
                finally{
                    if(d!=null)d.dispose();
                    if(old!=null && f!=null && !old.equals(f.getBody()))f.setBody(old);
                    log.write(key+"\t"+oldSize+"\t"+newSize+"\t"+region.getNumAddresses()+"\t"+state+"\t"+error+"\n");
                    log.flush();attempted++;
                    if(attempted%100==0 || jumps.containsKey(key))println("Range candidates attempted="+attempted+" last="+key+" status="+state);
                }
            }
        }
        println("Range-recovery attempts recorded="+attempted+" of "+(candidates.size()-1));
    }
}
