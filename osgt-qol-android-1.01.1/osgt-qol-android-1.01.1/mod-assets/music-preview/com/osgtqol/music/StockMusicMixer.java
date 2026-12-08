package com.osgtqol.music;

import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTimestamp;
import android.media.AudioTrack;
import android.media.MediaCodec;
import android.media.MediaExtractor;
import android.media.MediaFormat;
import android.os.Process;
import android.util.Log;
import java.io.*;
import java.nio.*;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedQueue;

// Independent PCM output clock for actual native sheet-note events.
// No song recording or imported song data is used by this class.
final class StockMusicMixer {
    private static final String TAG="OSGTMusic";
    private static final int CHUNK=256,MAX_BYTES=4*1024*1024,MAX_CACHE=64*1024*1024;
    private static volatile Session current;
    static synchronized boolean prepare(Context context,String[] keys,String[] paths) {
        stop();
        if(context==null||keys==null||paths==null||keys.length==0||keys.length!=paths.length||keys.length>320)return false;
        Session s=new Session(context.getApplicationContext(),keys,paths);
        current=s;s.start();return true;
    }
    static synchronized void stop() {
        Session s=current;current=null;
        if(s!=null){s.running=false;s.interrupt();}
    }
    static int state(){Session s=current;return s==null?-1:s.state;}
    static boolean queue(String key,float gain,int delayMs) {
        Session s=current;
        if(s==null||!s.running||s.state!=1||delayMs<15||delayMs>300||Float.isNaN(gain)||Float.isInfinite(gain))return false;
        Sample sample=s.samples.get(key);
        if(sample==null||s.events.size()>=512)return false;
        s.events.add(new Event(sample,Math.max(0,Math.min(1,gain)),System.nanoTime()+delayMs*1000000L));
        return true;
    }
    private static final class Sample {
        final float[] stereo;
        Sample(float[] data){stereo=data;}
    }
    private static final class Event {
        final Sample sample;final float gain;final long due;
        Event(Sample s,float g,long t){sample=s;gain=g;due=t;}
    }
    private static final class Voice {
        final Event event;final long start;
        Voice(Event e,long s){event=e;start=s;}
    }
    private static final class Session extends Thread {
        final Context context;final String[] keys,paths;
        final HashMap<String,Sample> samples=new HashMap<String,Sample>();
        final ConcurrentLinkedQueue<Event> events=new ConcurrentLinkedQueue<Event>();
        final ArrayList<Voice> voices=new ArrayList<Voice>();
        volatile boolean running=true;volatile int state=0;
        Session(Context c,String[] k,String[] p){super("OSGT-sheet-PCM");context=c;keys=k;paths=p;}
        @Override public void run() {
            AudioTrack track=null;
            try {
                int rate=AudioTrack.getNativeOutputSampleRate(AudioManager.STREAM_MUSIC);
                if(rate<8000||rate>96000)rate=48000;
                int memory=0;
                for(int i=0;i<keys.length&&running;++i) {
                    Sample sample=decode(context,keys[i],paths[i],rate);
                    memory+=sample.stereo.length*4;
                    if(memory>MAX_CACHE)throw new IOException("Sample cache limit");
                    samples.put(keys[i],sample);
                }
                if(!running)return;
                int min=AudioTrack.getMinBufferSize(rate,AudioFormat.CHANNEL_OUT_STEREO,AudioFormat.ENCODING_PCM_16BIT);
                if(min<=0)throw new IOException("Audio buffer unavailable");
                // Small streaming buffer; 180ms of scheduling lead is larger
                // than this buffer on ordinary Android audio devices.
                int bytes=Math.max(min,CHUNK*4*4);
                if(bytes/4.0/rate>.12)throw new IOException("Audio buffer too large");
                track=new AudioTrack(AudioManager.STREAM_MUSIC,rate,AudioFormat.CHANNEL_OUT_STEREO,
                    AudioFormat.ENCODING_PCM_16BIT,bytes,AudioTrack.MODE_STREAM);
                if(track.getState()!=AudioTrack.STATE_INITIALIZED)throw new IOException("AudioTrack unavailable");
                Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO);
                float[] mix=new float[CHUNK*2];short[] pcm=new short[CHUNK*2];
                track.play();
                long written=0,origin=0,started=System.nanoTime();
                int late=0,playedNotes=0;
                AudioTimestamp timestamp=new AudioTimestamp();
                while(running) {
                    long now=System.nanoTime();
                    if(origin==0) {
                        if(track.getTimestamp(timestamp)&&timestamp.framePosition>0)
                            origin=timestamp.nanoTime-timestamp.framePosition*1000000000L/rate;
                        else if(now-started>350000000L) {
                            long head=track.getPlaybackHeadPosition()&0xffffffffL;
                            if(head>0)origin=now-head*1000000000L/rate;
                        }
                        if(origin!=0) {
                            state=1;
                            Log.i(TAG,"PCM stock sheet mixer ready: "+samples.size()+" samples, "+rate+" Hz");
                        } else if(now-started>3000000000L)throw new IOException("Audio clock unavailable");
                    }
                    Event event;
                    while((event=events.poll())!=null) {
                        if(origin==0)continue;
                        long target=Math.round((event.due-origin)*(rate/1000000000.0));
                        if(target<written){target=written;++late;}
                        if(voices.size()<256){voices.add(new Voice(event,target));++playedNotes;}
                    }
                    Arrays.fill(mix,0);
                    for(int i=voices.size()-1;i>=0;--i) {
                        Voice v=voices.get(i);float[] sample=v.event.sample.stereo;
                        long end=v.start+sample.length/2;
                        if(end<=written){voices.remove(i);continue;}
                        int from=(int)Math.max(0,v.start-written);
                        int to=(int)Math.min(CHUNK,end-written);
                        for(int j=from;j<to;++j) {
                            int si=(int)(written+j-v.start)*2,di=j*2;
                            mix[di]+=sample[si]*v.event.gain;mix[di+1]+=sample[si+1]*v.event.gain;
                        }
                    }
                    for(int i=0;i<pcm.length;++i)pcm[i]=(short)Math.round(Math.max(-1f,Math.min(1f,mix[i]))*32767f);
                    int pos=0;
                    while(running&&pos<pcm.length) {
                        int n=track.write(pcm,pos,pcm.length-pos);
                        if(n<=0||(n&1)!=0)throw new IOException("AudioTrack write failed: "+n);
                        pos+=n;written+=n/2;
                    }
                    if(playedNotes>=128) {
                        Log.i(TAG,"PCM notes="+playedNotes+" late="+late+" underruns="+
                            (android.os.Build.VERSION.SDK_INT>=24?track.getUnderrunCount():-1));
                        playedNotes=late=0;
                    }
                }
            } catch(Exception e) {if(running)Log.w(TAG,"Stock PCM fallback: "+e.getMessage());}
            finally {
                running=false;state=-1;events.clear();
                if(track!=null){try{track.pause();track.flush();}catch(Exception ignored){}track.release();}
            }
        }
    }
    private static void copyBounded(InputStream in,File target)throws IOException {
        try(InputStream input=in;FileOutputStream out=new FileOutputStream(target)) {
            byte[] buf=new byte[8192];int n,total=0;
            while((n=input.read(buf))!=-1){if(n==0)continue;total+=n;if(total>MAX_BYTES)throw new IOException("Note asset too large");out.write(buf,0,n);}
        }
    }
    private static List<String> candidates(String path) {
        ArrayList<String> list=new ArrayList<String>();
        if(path==null||path.isEmpty())return list;
        list.add(path);int dot=path.lastIndexOf('.');
        if(dot>path.lastIndexOf('/'))for(String ext:new String[]{".ogg",".mp3",".wav"}){
            String other=path.substring(0,dot)+ext;if(!list.contains(other))list.add(other);
        }
        return list;
    }
    private static File source(Context context,String key,String path)throws IOException {
        LinkedHashSet<String> names=new LinkedHashSet<String>();
        names.addAll(candidates(path));names.addAll(candidates(key));
        for(String name:names) {
            File f=new File(name);
            if(f.isFile()&&f.length()>0&&f.length()<=MAX_BYTES)return f;
            if(!f.isAbsolute()) {
                for(File dir:new File[]{context.getFilesDir(),context.getCacheDir(),context.getExternalFilesDir(null)}) {
                    if(dir==null)continue;
                    File file=new File(dir,name);
                    if(file.isFile()&&file.length()>0&&file.length()<=MAX_BYTES)return file;
                }
            }
        }
        return null;
    }
    private static Sample decode(Context context,String key,String path,int rate)throws Exception {
        File f=source(context,key,path),temporary=null;
        MediaExtractor extractor=new MediaExtractor();
        MediaCodec codec=null;boolean started=false;
        try {
            if(f!=null)extractor.setDataSource(f.getAbsolutePath());
            else {
                boolean found=false;
                LinkedHashSet<String> names=new LinkedHashSet<String>();
                names.addAll(candidates(path));names.addAll(candidates(key));
                for(String name:names) {
                    if(name.startsWith("/"))continue;
                    try(AssetFileDescriptor afd=context.getAssets().openFd(name)) {
                        extractor.setDataSource(afd.getFileDescriptor(),afd.getStartOffset(),afd.getLength());
                        found=true;break;
                    }catch(IOException ignored){}
                    try {
                        temporary=File.createTempFile("qol-note-",".audio",context.getCacheDir());
                        copyBounded(context.getAssets().open(name),temporary);
                        extractor.setDataSource(temporary.getAbsolutePath());found=true;break;
                    }catch(IOException ignored){if(temporary!=null){temporary.delete();temporary=null;}}
                }
                if(!found)throw new IOException("Missing note "+key);
            }
            MediaFormat format=null;
            for(int i=0;i<extractor.getTrackCount();++i) {
                MediaFormat candidate=extractor.getTrackFormat(i);
                String mime=candidate.getString(MediaFormat.KEY_MIME);
                if(mime!=null&&mime.startsWith("audio/")){extractor.selectTrack(i);format=candidate;break;}
            }
            if(format==null)throw new IOException("No audio track "+key);
            int sampleRate=format.getInteger(MediaFormat.KEY_SAMPLE_RATE),channels=format.getInteger(MediaFormat.KEY_CHANNEL_COUNT);
            String mime=format.getString(MediaFormat.KEY_MIME);
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();
            if("audio/raw".equals(mime)) {
                if(format.containsKey("pcm-encoding")&&format.getInteger("pcm-encoding")!=2)throw new IOException("Unsupported PCM");
                ByteBuffer buffer=ByteBuffer.allocate(65536);byte[] data=new byte[65536];
                while(true) {
                    buffer.clear();int n=extractor.readSampleData(buffer,0);if(n<0)break;
                    if(n>data.length||bytes.size()+n>MAX_BYTES)throw new IOException("PCM too large");
                    buffer.position(0);buffer.get(data,0,n);bytes.write(data,0,n);extractor.advance();
                }
            } else {
                codec=MediaCodec.createDecoderByType(mime);
                codec.configure(format,null,null,0);codec.start();started=true;
                MediaCodec.BufferInfo info=new MediaCodec.BufferInfo();
                boolean inputDone=false,outputDone=false;long until=System.nanoTime()+8000000000L;
                while(!outputDone) {
                    if(Thread.currentThread().isInterrupted()||System.nanoTime()>until)throw new IOException("Note decoding interrupted");
                    if(!inputDone) {
                        int index=codec.dequeueInputBuffer(10000);
                        if(index>=0) {
                            ByteBuffer buffer=codec.getInputBuffer(index);buffer.clear();
                            int n=extractor.readSampleData(buffer,0);
                            if(n<0){codec.queueInputBuffer(index,0,0,0,MediaCodec.BUFFER_FLAG_END_OF_STREAM);inputDone=true;}
                            else {codec.queueInputBuffer(index,0,n,extractor.getSampleTime(),0);extractor.advance();}
                        }
                    }
                    int index=codec.dequeueOutputBuffer(info,10000);
                    if(index==MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        MediaFormat out=codec.getOutputFormat();
                        sampleRate=out.getInteger(MediaFormat.KEY_SAMPLE_RATE);channels=out.getInteger(MediaFormat.KEY_CHANNEL_COUNT);
                        if(out.containsKey("pcm-encoding")&&out.getInteger("pcm-encoding")!=2)throw new IOException("Unsupported decoder PCM");
                    } else if(index>=0) {
                        if(info.size>0) {
                            if(bytes.size()+info.size>MAX_BYTES)throw new IOException("Decoded note too large");
                            ByteBuffer buffer=codec.getOutputBuffer(index);buffer.position(info.offset);buffer.limit(info.offset+info.size);
                            byte[] data=new byte[info.size];buffer.get(data);bytes.write(data);
                        }
                        outputDone=(info.flags&MediaCodec.BUFFER_FLAG_END_OF_STREAM)!=0;
                        codec.releaseOutputBuffer(index,false);
                    }
                }
            }
            if(channels<1||channels>2||sampleRate<8000||sampleRate>192000)throw new IOException("Unsupported note format");
            ShortBuffer samples=ByteBuffer.wrap(bytes.toByteArray()).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
            int frames=samples.remaining()/channels;
            if(frames<1||frames>sampleRate*8)throw new IOException("Unsupported note length");
            int count=(int)Math.ceil(frames*(double)rate/sampleRate);float[] stereo=new float[count*2];
            for(int i=0;i<count;++i) {
                double position=i*(double)sampleRate/rate;int a=Math.min(frames-1,(int)position),b=Math.min(frames-1,a+1);
                float fraction=(float)(position-a);
                for(int ch=0;ch<2;++ch) {
                    int c=Math.min(ch,channels-1);
                    stereo[i*2+ch]=(samples.get(a*channels+c)*(1-fraction)+samples.get(b*channels+c)*fraction)/32768f;
                }
            }
            return new Sample(stereo);
        } finally {
            if(codec!=null){if(started)try{codec.stop();}catch(Exception ignored){}codec.release();}
            extractor.release();if(temporary!=null)temporary.delete();
        }
    }
}
