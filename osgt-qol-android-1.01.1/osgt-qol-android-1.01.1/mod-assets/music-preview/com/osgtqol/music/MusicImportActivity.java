package com.osgtqol.music;

import android.app.Activity;
import android.app.Application;
import android.app.Fragment;
import android.app.FragmentManager;
import java.lang.ref.WeakReference;
import java.io.FilenameFilter;
import android.content.Context;
import android.content.Intent;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.media.AudioAttributes;
import android.media.SoundPool;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.widget.Toast;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;

public final class MusicImportActivity extends Fragment {
    private static final int PICK=4031;
    private static final int MAX_FILE=12+168*4096+9;
    private static volatile WeakReference<Activity> active=new WeakReference<Activity>(null);
    private static boolean installed;
    private static final String TAG="osgtqol.music.picker";
    public static synchronized void install(Context context) {
        if(installed)return;
        Application app=(Application)context.getApplicationContext();
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            public void onActivityCreated(Activity a,Bundle b){active=new WeakReference<Activity>(a);}
            public void onActivityStarted(Activity a){active=new WeakReference<Activity>(a);}
            public void onActivityResumed(Activity a){active=new WeakReference<Activity>(a);}
            public void onActivityPaused(Activity a){}
            public void onActivityStopped(Activity a){}
            public void onActivitySaveInstanceState(Activity a,Bundle b){}
            public void onActivityDestroyed(Activity a){if(active.get()==a)active=new WeakReference<Activity>(null);}
        });
        installed=true;
    }
    public static boolean openPicker(Context context) {
        final Activity a=active.get();
        if(a==null||a.isFinishing())return false;
        a.runOnUiThread(new Runnable() {
            public void run() {
                try {
                    FragmentManager fm=a.getFragmentManager();
                    if(fm.findFragmentByTag(TAG)!=null)return;
                    fm.beginTransaction().add(new MusicImportActivity(),TAG).commitAllowingStateLoss();
                    fm.executePendingTransactions();
                } catch(RuntimeException e) {Toast.makeText(a,"Document picker unavailable",Toast.LENGTH_LONG).show();}
            }
        });
        return true;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if(state!=null)return;
        try {
            Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivityForResult(i,PICK);
        } catch(RuntimeException e) {message("Document picker unavailable");closePicker();}
    }
    private void message(String s) {Activity a=getActivity();if(a!=null)Toast.makeText(a,s,Toast.LENGTH_LONG).show();}
    private void closePicker() {
        FragmentManager fm=getFragmentManager();
        if(fm!=null)fm.beginTransaction().remove(this).commitAllowingStateLoss();
    }
    private String fileName(Uri uri) {
        String n=null;
        try(Cursor c=getActivity().getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)) {
            if(c!=null&&c.moveToFirst())n=c.getString(0);
        } catch(RuntimeException ignored) {}
        return n;
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request!=PICK)return;
        if(result!=Activity.RESULT_OK||data==null||data.getData()==null){closePicker();return;}
        File tmp=null;
        try {
            Uri uri=data.getData();String name=fileName(uri);
            if(name==null||!name.toLowerCase(Locale.ROOT).endsWith(".gmsf"))throw new IOException("Select a .GMSF file");
            String stem=name.substring(0,name.length()-5).replaceAll("[^A-Za-z0-9._ -]","_");
            if(stem.length()>80)stem=stem.substring(0,80);
            if(stem.trim().isEmpty())stem="Song";
            File dir=new File(getActivity().getFilesDir(),"music-preview");
            if(!dir.isDirectory()&&!dir.mkdirs())throw new IOException("Cannot create music folder");
            String[] existing=dir.list(new FilenameFilter() { public boolean accept(File d,String n) { return n.toLowerCase(Locale.ROOT).endsWith(".gmsf"); } });
            if(existing!=null&&existing.length>=64)throw new IOException("Song library is full (64 files)");
            File dest=new File(dir,stem+".GMSF");
            for(int i=2;dest.exists();++i)dest=new File(dir,stem+" ("+i+").GMSF");
            tmp=File.createTempFile("import-",".part",dir);
            int total=0;
            try(InputStream in=getActivity().getContentResolver().openInputStream(uri);FileOutputStream out=new FileOutputStream(tmp)) {
                if(in==null)throw new IOException("Cannot open file");
                byte[] buf=new byte[8192];int got;
                while((got=in.read(buf))!=-1) {
                    if(got==0)continue;
                    total+=got;if(total>MAX_FILE)throw new IOException("GMSF file too large");
                    out.write(buf,0,got);
                }
                out.getFD().sync();
            }
            // Check the same structural bounds as the native parser before accepting the file.
            byte[] b=new byte[total];
            try(java.io.FileInputStream in=new java.io.FileInputStream(tmp)) {
                int pos=0;while(pos<b.length){int got=in.read(b,pos,b.length-pos);if(got<0)throw new IOException("Truncated file");pos+=got;}
            }
            validate(b);
            if(!tmp.renameTo(dest))throw new IOException("Cannot save song");
            tmp=null;message("Imported "+dest.getName());
        } catch(IOException|RuntimeException e) {message("Import failed: "+e.getMessage());}
        finally {if(tmp!=null)tmp.delete();closePicker();}
    }
    private static int u(byte b){return b&255;}
    private static boolean audible(int t){return t>=1&&t<=34&&t!=8&&t!=12&&t!=13&&t!=15;}
    private static void validate(byte[] b)throws IOException {
        if(b.length<12||b[0]!='G'||b[1]!='M'||b[2]!='S'||b[3]!='F'||b[4]!=1||b[5]!=15||b[10]!=14)throw new IOException("Unsupported GMSF header");
        int bpm=u(b[6]),w=u(b[8])+256*u(b[9]),p=12;boolean any=false;
        if(bpm<20||bpm>200||w<1||w>4096||b.length<12+14*w||b.length>12+168*w+9)throw new IOException("Invalid GMSF dimensions");
        for(int i=0;i<14*w;i++) {
            if(p>=b.length)throw new IOException("Truncated grid");
            int t=u(b[p++]);if(t>34)throw new IOException("Unknown sheet");
            any|=t!=0;
            if(t==15) {
                if(b.length-p<11||u(b[p+10])>100)throw new IOException("Invalid audio rack");
                for(int k=0;k<5;k++){int n=u(b[p+2*k]);if(n!=0&&(!audible(n)||u(b[p+2*k+1])>=14))throw new IOException("Invalid rack note");}
                p+=11;
            }
        }
        byte[] trailer={77,69,84,65,0,70,83,77,71};
        if(p!=b.length) {
            if(b.length-p!=trailer.length)throw new IOException("Unsupported trailer");
            for(int i=0;i<trailer.length;i++)if(b[p+i]!=trailer[i])throw new IOException("Invalid trailer");
        }
        if(!any)throw new IOException("Empty song");
    }

    // Independent local SoundPool; never use game networking or world music state.
    private static SoundPool pool;
    private static final HashMap<String,Integer> samples=new HashMap<>();
    private static final HashSet<Integer> pending=new HashSet<>();
    private static final ArrayList<File> temporary=new ArrayList<>();
    private static boolean failed;
    public static synchronized boolean prepareAudio(Context context,String[] paths) {
        stopAudio();
        if(paths.length==0||paths.length>512)return false;
        try {
            pool=new SoundPool.Builder().setMaxStreams(70).setAudioAttributes(
                new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_GAME)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build()).build();
            pool.setOnLoadCompleteListener(new SoundPool.OnLoadCompleteListener(){ public void onLoadComplete(SoundPool source,int id,int status){
                synchronized(MusicImportActivity.class){
                    if(source!=pool)return;
                    pending.remove(id);if(status!=0)failed=true;
                }
            }});
            for(String path:paths) {
                if(!path.matches("audio/notes/[a-z_]+[0-9]+\\.wav"))throw new IOException("Invalid audio path");
                int id;
                try(AssetFileDescriptor afd=context.getAssets().openFd(path)) {id=pool.load(afd,1);}
                catch(IOException ex) {
                    File f=File.createTempFile("qol-note-",".wav",context.getCacheDir());temporary.add(f);
                    try(InputStream in=context.getAssets().open(path);FileOutputStream out=new FileOutputStream(f)){
                        byte[] buf=new byte[8192];int n,total=0;
                        while((n=in.read(buf))!=-1){total+=n;if(total>2*1024*1024)throw new IOException("Audio asset too large");out.write(buf,0,n);}
                    }
                    id=pool.load(f.getAbsolutePath(),1);
                }
                if(id==0)throw new IOException("Cannot load note");
                samples.put(path,id);pending.add(id);
            }
            return true;
        } catch(IOException|RuntimeException e) {stopAudio();return false;}
    }
    public static synchronized int audioReady() {
        return pool==null||failed?-1:pending.isEmpty()?1:0;
    }
    public static synchronized void playNote(String path,float gain) {
        if(pool==null||failed||!pending.isEmpty())return;
        Integer id=samples.get(path);if(id==null)return;
        float v=.25f*Math.max(0,Math.min(1,gain));pool.play(id,v,v,1,0,1);
    }
    public static synchronized void stopAudio() {
        if(pool!=null){pool.release();pool=null;}
        samples.clear();pending.clear();failed=false;
        for(File f:temporary)f.delete();temporary.clear();
    }
}
