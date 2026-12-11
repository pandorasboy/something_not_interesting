package com.osgtqol.music;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.app.Fragment;
import android.app.FragmentManager;
import java.lang.ref.WeakReference;

import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.widget.Toast;
import java.io.File;

import java.io.InputStream;
import java.io.IOException;
import java.util.List;
import java.util.Collections;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MusicImportActivity extends Fragment {
    private static final int PICK=4031;
    private static final Executor IMPORTS=Executors.newSingleThreadExecutor();
    private static final AtomicBoolean EXPORTING=new AtomicBoolean();
    private static native String validateSong(byte[] bytes);
    private static native String validateTiles(byte[] bytes);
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
            public void onActivitySaveInstanceState(Activity a,Bundle b){
                if(android.os.Build.VERSION.SDK_INT<26)return;
                List<Fragment> fragments=a.getFragmentManager().getFragments();
                if(fragments.size()==1 && fragments.get(0) instanceof MusicImportActivity)
                    b.remove("android:fragments");
            }
            public void onActivityDestroyed(Activity a){if(active.get()==a)active=new WeakReference<Activity>(null);}
        });
        installed=true;
    }
    public static boolean exportSong(Context context,String world,byte[] bytes,String rackReport) {
        if(!EXPORTING.compareAndSet(false,true)) return false;
        Context app=context.getApplicationContext();
        IMPORTS.execute(() -> {
            String message;
            try {
                message="Exported "+MusicExport.save(app,world,bytes);
                if(!rackReport.isEmpty())message+="\n"+rackReport;
            } catch(IOException|RuntimeException error) {
                message="Music export failed: "+error.getMessage();
            } finally {
                EXPORTING.set(false);
            }
            final String result=message;
            new Handler(Looper.getMainLooper()).post(() -> Toast.makeText(app,result,Toast.LENGTH_LONG).show());
        });
        return true;
    }
    public static boolean exportTiles(Context context, String world, byte[] bytes) {
        if (!EXPORTING.compareAndSet(false, true)) return false;
        Context app = context.getApplicationContext();
        IMPORTS.execute(() -> {
            String message;
            try {
                String name = world + "-" + System.currentTimeMillis() + ".gtiles";
                message = "Exported " + MusicExport.save(app, name, "application/octet-stream", bytes);
                try {
                    MusicFiles.store(new File(app.getFilesDir(), "tile-layouts"), world + ".gtiles", bytes, ".gtiles", "World");
                } catch (IOException | RuntimeException error) {
                    message += "\nLibrary copy failed: " + error.getMessage();
                }
            } catch (IOException | RuntimeException error) {
                message = "Tile export failed: " + error.getMessage();
            } finally {
                EXPORTING.set(false);
            }
            final String report = message;
            new Handler(Looper.getMainLooper()).post(() -> Toast.makeText(app,report,Toast.LENGTH_LONG).show());
        });
        return true;
    }

    public static boolean openPicker(Context context) { return openDocument(false); }
    public static boolean openTilePicker(Context context) { return openDocument(true); }

    private static boolean openDocument(boolean tiles) {
        final Activity a=active.get();
        if(a==null||a.isFinishing())return false;
        a.runOnUiThread(new Runnable() {
            public void run() {
                try {
                    FragmentManager fm=a.getFragmentManager();
                    if(fm.findFragmentByTag(TAG)!=null)return;
                    if(android.os.Build.VERSION.SDK_INT>=26 && !fm.getFragments().isEmpty()) {
                        Toast.makeText(a,"Close the current Android dialog before importing",Toast.LENGTH_LONG).show();
                        return;
                    }
                    MusicImportActivity fragment = new MusicImportActivity();
                    Bundle args = new Bundle();
                    args.putBoolean("tiles", tiles);
                    fragment.setArguments(args);
                    fm.beginTransaction().add(fragment,TAG).commitAllowingStateLoss();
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
    private static String fileName(Context context,Uri uri) {
        String n=null;
        try(Cursor c=context.getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)) {
            if(c!=null&&c.moveToFirst())n=c.getString(0);
        } catch(RuntimeException ignored) {}
        return n;
    }
    @Override public void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request!=PICK)return;
        if(result!=Activity.RESULT_OK||data==null||data.getData()==null){closePicker();return;}
        final Activity host=getActivity();
        closePicker();
        if(host==null)return;
        final Context context=host.getApplicationContext();
        final Uri uri=data.getData();
        final boolean tiles=getArguments()!=null && getArguments().getBoolean("tiles");
        IMPORTS.execute(() -> {
            List<String> results;
            try(InputStream in=context.getContentResolver().openInputStream(uri)) {
                if (tiles) {
                    String name = MusicFiles.importTiles(in, fileName(context,uri),
                            new File(context.getFilesDir(),"tile-layouts"), MusicImportActivity::validateTiles);
                    results=Collections.singletonList("Imported " + name);
                } else {
                    results=MusicFiles.importFile(in,fileName(context,uri),
                            new File(context.getFilesDir(),"music-preview"),context.getCacheDir(),
                            MusicImportActivity::validateSong);
                }
            } catch(IOException|RuntimeException e) {
                results=Collections.singletonList("Import failed: "+e.getMessage());
            }
            final String report=android.text.TextUtils.join("\n",results);
            host.runOnUiThread(() -> {
                if(host.isFinishing()||host.isDestroyed()) {
                    Toast.makeText(context,tiles ? "Tile import finished. Open /tiles to see layouts."
                                                 : "Music import finished. Open /music to see saved songs.",
                            Toast.LENGTH_LONG).show();
                    return;
                }
                new AlertDialog.Builder(host).setTitle(tiles ? "Tile import" : "Music import").setMessage(report)
                        .setPositiveButton(android.R.string.ok,null).show();
            });
        });
    }
}
