package com.osgtqol.music;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

final class MusicFiles {
    static final int MAX_FILE = 12 + 168 * 4096 + 9;
    static final int MAX_ARCHIVE = 24 * 1024 * 1024;
    static final int MAX_ENTRIES = 128;
    private static final int MAX_SONGS = 64;

    interface Validator {
        String error(byte[] bytes);
    }

    static List<String> importFile(InputStream in, String name, File directory, File cache, Validator validator)
            throws IOException {
        if (in == null) throw new IOException("Cannot open document");
        List<String> results = new ArrayList<>();
        if (hasExtension(name, ".gmsf")) {
            results.add(attempt(in, name, -1, -1, directory, validator));
        } else if (hasExtension(name, ".zip")) {
            File archive = File.createTempFile("music-", ".zip", cache);
            try {
                try (OutputStream out = new FileOutputStream(archive)) {
                    copy(in, out, MAX_ARCHIVE);
                }
                try (ZipFile zip = new ZipFile(archive)) {
                    if (zip.size() > MAX_ENTRIES) throw new IOException("ZIP exceeds 128 entries");
                    Set<String> names = new HashSet<>();
                    Enumeration<? extends ZipEntry> entries = zip.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry entry = entries.nextElement();
                        String path = entry.getName();
                        if (!safePath(path, entry.isDirectory())) {
                            results.add("Skipped " + display(path) + " (unsafe path)");
                        } else if (!entry.isDirectory() && hasExtension(path, ".gmsf")) {
                            if (!names.add(path)) {
                                results.add("Skipped " + display(path) + " (duplicate ZIP path)");
                                continue;
                            }
                            try (InputStream song = zip.getInputStream(entry)) {
                                results.add(attempt(song, path, entry.getSize(), entry.getCrc(), directory, validator));
                            } catch (IOException | RuntimeException e) {
                                results.add("Failed " + display(path) + ": " + e.getMessage());
                            }
                        }
                    }
                }
            } finally {
                archive.delete();
            }
            if (results.isEmpty()) results.add("ZIP contains no .GMSF songs");
        } else {
            throw new IOException("Select a .GMSF or .ZIP file");
        }
        return results;
    }

    private static boolean hasExtension(String name, String ext) {
        return name != null && name.toLowerCase(Locale.ROOT).endsWith(ext);
    }

    private static boolean safePath(String path, boolean directory) {
        if (path.isEmpty() || path.length() > 512 || path.indexOf('\\') >= 0 || path.indexOf(':') >= 0)
            return false;
        for (int i = 0; i < path.length(); ++i)
            if (Character.isISOControl(path.charAt(i))) return false;
        String relative = directory ? path.substring(0, path.length() - 1) : path;
        for (String part : relative.split("/", -1))
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
        return true;
    }

    private static String display(String path) {
        return path.substring(0, Math.min(path.length(), 512)).replaceAll("[\\p{Cntrl}]", "_");
    }

    private static void copy(InputStream in, OutputStream out, int limit) throws IOException {
        byte[] buffer = new byte[8192];
        int total = 0;
        for (;;) {
            int count = in.read(buffer);
            if (count < 0) return;
            total += count;
            if (total > limit) throw new IOException("File exceeds size limit");
            out.write(buffer, 0, count);
        }
    }

    private static String attempt(InputStream in, String path, long size, long crc, File directory,
                                  Validator validator) {
        try {
            if (size > MAX_FILE) throw new IOException("GMSF exceeds size limit");
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            copy(in, data, MAX_FILE);
            byte[] bytes = data.toByteArray();
            if (size >= 0 && size != bytes.length) throw new IOException("ZIP entry size mismatch");
            if (crc >= 0) {
                CRC32 actual = new CRC32();
                actual.update(bytes);
                if (actual.getValue() != crc) throw new IOException("ZIP entry checksum mismatch");
            }
            String error = validator.error(bytes);
            if (error != null) throw new IOException(error);
            String name = path.substring(path.lastIndexOf('/') + 1);
            return "Imported " + display(path) + " as " + store(directory, name, bytes);
        } catch (IOException | RuntimeException e) {
            return "Failed " + display(path) + ": " + e.getMessage();
        }
    }

    static String importTiles(InputStream in, String name, File directory, Validator validator) throws IOException {
        if (in == null || !hasExtension(name, ".gtiles")) throw new IOException("Select a .gtiles file");
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        copy(in, data, 16 + 64 + 28 * 256 * 256 + 8 * 16384 + 4 + 8 * 65534 + 2 + 1024 * (2 + 32 * 32 * 4));
        byte[] bytes = data.toByteArray();
        String error = validator.error(bytes);
        if (error != null) throw new IOException(error);
        return store(directory, name, bytes, ".gtiles", "World");
    }

    // All picker imports share one writer. A reader sees either the complete song or no file.
    private static synchronized String store(File directory, String name, byte[] bytes) throws IOException {
        return store(directory, name, bytes, ".GMSF", "Song");
    }

    static synchronized String store(File directory, String name, byte[] bytes, String extension,
                                     String fallback) throws IOException {
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Cannot create import folder");
        String[] existing = directory.list((dir, file) -> hasExtension(file, extension.toLowerCase(Locale.ROOT)));
        if (existing == null) throw new IOException("Cannot read import folder");
        if (existing.length >= MAX_SONGS) throw new IOException("Library is full (64 files)");
        Set<String> reserved = new HashSet<>();
        for (String file : existing) reserved.add(file.toLowerCase(Locale.ROOT));
        String stem = name.substring(0, name.length() - extension.length()).replaceAll("[^A-Za-z0-9._ -]", "_");
        stem = stem.substring(0, Math.min(80, stem.length())).trim();
        if (stem.isEmpty()) stem = fallback;
        String dest = stem + extension;
        for (int i = 2; reserved.contains(dest.toLowerCase(Locale.ROOT)); ++i)
            dest = stem + " (" + i + ")" + extension;
        File tmp = File.createTempFile("import-", ".part", directory);
        try {
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(bytes);
                out.getFD().sync();
            }
            if (!tmp.renameTo(new File(directory, dest))) throw new IOException("Cannot save file");
            return dest;
        } finally {
            tmp.delete();
        }
    }

    private MusicFiles() {}
}
