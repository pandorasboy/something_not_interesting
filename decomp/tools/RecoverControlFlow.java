// Recover switch control flow, not merely function body sizes.
// @category Growtopia
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.util.*;

public class RecoverControlFlow extends GhidraScript {
    private Address addr(String s){return toAddr(Long.parseUnsignedLong(s,16));}
    private String clean(String s){return s==null?"":s.replace('\t',' ').replace('\r',' ').replace('\n',' ');}
    private void save(Path p,String s)throws Exception{
        Files.createDirectories(p.getParent());Path t=Files.createTempFile(p.getParent(),".pending-",".tmp");
        try{Files.writeString(t,s);Files.move(t,p,StandardCopyOption.REPLACE_EXISTING);}finally{Files.deleteIfExists(t);}
    }
    private DecompInterface open(boolean tree,boolean code,boolean readonly,boolean heavy)throws Exception{
        DecompileOptions o=new DecompileOptions();
        o.setMaxJumpTableEntries(heavy?8192:4096);o.setMaxPayloadMBytes(heavy?384:128);o.setMaxInstructions(heavy?1000000:500000);
        o.setRespectReadOnly(readonly);
        DecompInterface d=new DecompInterface();d.setOptions(o);d.toggleSyntaxTree(tree);d.toggleCCode(code);
        if(!d.openProgram(currentProgram)){d.dispose();throw new IllegalStateException("Decompiler init failed");}
        return d;
    }
    private String ccode(DecompileResults r){
        return r.getDecompiledFunction()==null?null:r.getDecompiledFunction().getC();
    }
    @Override public void run()throws Exception{
        Path root=Paths.get(getScriptArgs()[0]).toAbsolutePath();
        if(!"594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52".equalsIgnoreCase(currentProgram.getExecutableSHA256()) ||
           currentProgram.getImageBase().getOffset()!=0x100000L)throw new IllegalStateException("ELF mismatch");
        List<String> plan=Files.readAllLines(root.resolve("control-flow-targets.tsv"));
        Map<String,List<String[]>> tables=new HashMap<>();
        List<String> raw=Files.readAllLines(root.resolve("verified-jump-targets.tsv"));
        for(String line:raw.subList(1,raw.size())){
            String[] r=line.split("\t");tables.computeIfAbsent(r[0],x->new ArrayList<>()).add(r);
        }
        Path out=root.resolve("control-flow-recovery");Files.createDirectories(out);
        FunctionManager fm=currentProgram.getFunctionManager();Listing listing=currentProgram.getListing();
        long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.MINUTES.toNanos(100);
        try(java.io.BufferedWriter log=Files.newBufferedWriter(out.resolve("attempts.tsv"))){
            log.write("entry\treason\tstatus\tbody_bytes\tverified_distinct_targets\tdecompiler_table_targets\tverified_targets_in_decompiler_table\tpcode_target_addresses\terror\n");log.flush();
            for(int i=1;i<plan.size();i++){
                monitor.checkCancelled();if(System.nanoTime()>=deadline){println("Time budget reached");break;}
                String[] r=plan.get(i).split("\t");String k=r[0];Address start=addr(k);
                Path dir=out.resolve(k.substring(0,k.length()-3)).resolve(k);
                Function f=fm.getFunctionAt(start);AddressSet old=null;
                String status="not_started",error="";long size=0;int expected=0,actual=0,matched=0,pcodeTargets=0;
                DecompInterface d=null;
                try{
                    if(f==null){status="entry_missing";continue;}
                    old=new AddressSet(f.getBody());
                    if(!r[1].equals("-")){
                        AddressSet region=new AddressSet(start,addr(r[1]).subtract(1));
                        boolean safe=region.contains(old);
                        Iterator<Function> it=fm.getFunctionsOverlapping(region);
                        while(it.hasNext())if(!it.next().getEntryPoint().equals(start))safe=false;
                        if(safe){
                            AddressSet missing=region.subtract(old);
                            DisassembleCommand cmd=new DisassembleCommand(missing,region,false);
                            cmd.enableCodeAnalysis(false);cmd.applyTo(currentProgram,monitor);
                            AddressSet expanded=new AddressSet(old);
                            InstructionIterator instructions=listing.getInstructions(region,true);
                            while(instructions.hasNext()){
                                Instruction ins=instructions.next();
                                if(region.contains(ins.getMinAddress(),ins.getMaxAddress()))expanded.add(ins.getMinAddress(),ins.getMaxAddress());
                            }
                            f.setBody(expanded);
                        }
                    }
                    size=f.getBody().getNumAddresses();
                    Set<Address> verified=new LinkedHashSet<>();Address branch=null;
                    for(String[] j:tables.getOrDefault(k,Collections.emptyList())){
                        branch=addr(j[1]);Address target=addr(j[3]);
                        if(!f.getBody().contains(target)||listing.getInstructionAt(target)==null)
                            throw new IllegalStateException("Target not decoded "+target);
                        verified.add(target);
                    }
                    expected=verified.size();
                    if(branch!=null){
                        Instruction ins=listing.getInstructionAt(branch);
                        if(ins==null||!ins.getFlowType().isComputed()||!ins.getFlowType().isJump())
                            throw new IllegalStateException("Expected computed jump at "+branch);
                        for(Address target:verified)ins.addOperandReference(0,target,RefType.COMPUTED_JUMP,SourceType.USER_DEFINED);
                        // Official SwitchOverride.java uses the same API. Distinct target set only;
                        // original selector-to-target mapping stays in verified-jump-targets.tsv.
                        new JumpTable(branch,new ArrayList<>(verified),true,0).writeOverride(f);
                        save(dir.resolve("verified-override-targets.txt"),verified.toString()+"\n");
                    }
                    int timeout=expected>0?900:r[2].contains("expanded_c_failed")?240:30;
                    d=open(false,true,true,expected>0);
                    DecompileResults result=d.decompileFunction(f,timeout,monitor);
                    monitor.checkCancelled();String code=ccode(result);
                    boolean ok=result.decompileCompleted()&&code!=null&&!code.isBlank()&&!code.contains("halt_baddata()");
                    error=clean(result.getErrorMessage());d.dispose();d=null;
                    if(!ok&&timeout>=240){
                        d=open(false,true,false,expected>0);result=d.decompileFunction(f,timeout,monitor);monitor.checkCancelled();code=ccode(result);
                        ok=result.decompileCompleted()&&code!=null&&!code.isBlank()&&!code.contains("halt_baddata()");
                        error=clean(result.getErrorMessage());d.dispose();d=null;
                    }
                    if(ok){save(dir.resolve("candidate.c"),code);status="candidate_c_exported";}
                    else status="candidate_c_failed";
                    // A C string alone cannot prove switch recovery. Inspect the decompiler's
                    // actual structured jump table and high-pcode instruction locations.
                    if(expected>0){
                        d=open(true,false,true,true);
                        DecompileResults ir=d.decompileFunction(f,900,monitor);monitor.checkCancelled();
                        HighFunction hf=ir.getHighFunction();
                        if(hf!=null){
                            Set<Address> seen=new HashSet<>();StringBuilder evidence=new StringBuilder();
                            JumpTable[] jt=hf.getJumpTables();
                            if(jt!=null)for(JumpTable t:jt){
                                if(!branch.equals(t.getSwitchAddress())||t.isEmpty())continue;
                                for(Address a:t.getCases())seen.add(a);
                            }
                            actual=seen.size();for(Address a:verified)if(seen.contains(a))matched++;
                            Set<Address> ops=new HashSet<>();Iterator<PcodeOpAST> pi=hf.getPcodeOps();
                            while(pi.hasNext()){PcodeOpAST op=pi.next();ops.add(op.getSeqnum().getTarget());}
                            for(Address a:verified){if(ops.contains(a))pcodeTargets++;evidence.append(a+"\t"+seen.contains(a)+"\t"+ops.contains(a)+"\n");}
                            save(dir.resolve("switch-evidence.tsv"),"target\tdecompiler_table\thigh_pcode_at_target\n"+evidence);
                            if(matched==expected&&seen.equals(verified))status=ok?"verified_target_set_c_candidate":"verified_target_set_ir_only";
                        }else error=error+" IR: "+clean(ir.getErrorMessage());
                    }
                }catch(Exception e){monitor.checkCancelled();status="exception";error=clean(e.toString());}
                finally{
                    if(d!=null)d.dispose();
                    if(f!=null&&old!=null&&!old.equals(f.getBody()))f.setBody(old);
                    log.write(k+"\t"+r[2]+"\t"+status+"\t"+size+"\t"+expected+"\t"+actual+"\t"+matched+"\t"+pcodeTargets+"\t"+error+"\n");
                    log.flush();println("Control flow target "+i+"/"+(plan.size()-1)+" "+k+" "+status+" matched="+matched+"/"+expected);
                }
            }
        }
    }
}
