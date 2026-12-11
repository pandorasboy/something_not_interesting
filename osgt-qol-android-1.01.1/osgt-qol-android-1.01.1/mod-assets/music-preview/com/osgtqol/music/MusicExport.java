package com.osgtqol.music;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;

final class MusicExport {
    static String save(Context context, String world, byte[] bytes) throws IOException {
        return save(context, world + "-" + System.currentTimeMillis() + ".gmsf", "application/x-gmsf", bytes);
    }

    static String save(Context context, String name, String mime, byte[] bytes) throws IOException {
        if (Build.VERSION.SDK_INT >= 29) return saveToDownloads(context.getContentResolver(), name, mime, bytes);

        File directory = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (directory == null || (!directory.isDirectory() && !directory.mkdirs()))
            throw new IOException("Downloads unavailable");
        File target = new File(directory, name);
        if (!target.createNewFile()) throw new IOException("Export already exists");
        boolean complete = false;
        try {
            try (FileOutputStream stream = new FileOutputStream(target)) {
                stream.write(bytes);
                stream.getFD().sync();
            }
            complete = true;
            return target.getAbsolutePath();
        } finally {
            if (!complete) target.delete();
        }
    }

    private static String saveToDownloads(ContentResolver resolver, String name, String mime, byte[] bytes) throws IOException {
        ContentValues info = new ContentValues();
        info.put(MediaStore.Downloads.DISPLAY_NAME, name);
        info.put(MediaStore.Downloads.MIME_TYPE, mime);
        info.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/");
        info.put(MediaStore.Downloads.IS_PENDING, 1);
        Uri downloads = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
        Uri item = resolver.insert(downloads, info);
        if (item == null) throw new IOException("Downloads unavailable");

        boolean complete = false;
        try {
            try (OutputStream stream = resolver.openOutputStream(item, "w")) {
                if (stream == null) throw new IOException("Cannot open export");
                stream.write(bytes);
            }
            info.clear();
            info.put(MediaStore.Downloads.IS_PENDING, 0);
            if (resolver.update(item, info, null, null) != 1) throw new IOException("Cannot publish export");
            complete = true;
            return "Downloads/" + displayName(resolver,item,name);
        } finally {
            if (!complete) resolver.delete(item, null, null);
        }
    }

    private static String displayName(ContentResolver resolver, Uri item, String fallback) {
        try (Cursor cursor = resolver.query(item,new String[]{MediaStore.Downloads.DISPLAY_NAME},
                                            null,null,null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getString(0);
        } catch (RuntimeException ignored) {}
        return fallback;
    }

    private MusicExport() {}
}
