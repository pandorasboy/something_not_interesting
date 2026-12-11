package com.osgtqol.music;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class MusicFilesTest {
    private static final byte[] SONG = new byte[] {'G','M','S','F',1,15,(byte)150,0,1,0,14,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0};
    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }

    private static void entry(ZipOutputStream zip, String name, byte[] data) throws IOException {
        ZipEntry e = new ZipEntry(name);
        CRC32 crc = new CRC32();
        crc.update(data);
        e.setMethod(ZipEntry.STORED);
        e.setSize(data.length);
        e.setCrc(crc.getValue());
        zip.putNextEntry(e);
        zip.write(data);
        zip.closeEntry();
    }

    private static List<String> importBytes(byte[] data, String name, File root) throws IOException {
        return MusicFiles.importFile(new ByteArrayInputStream(data), name,
                new File(root, "music-preview"), root,
                bytes -> Arrays.equals(bytes, SONG) ? null : "Invalid song fixture");
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("music-import-test");
        File root = dir.toFile();
        try {
            List<String> standalone = importBytes(SONG, "Song.GMSF", root);
            check(standalone.size() == 1 && standalone.get(0).startsWith("Imported"));
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] damaged = new byte[] {27, 81, 22, 19, 66, 38};
            try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
                entry(zip, "damaged.gmsf", damaged);
                entry(zip, "../outside.gmsf", SONG);
                entry(zip, "a\\b.gmsf", SONG);
                entry(zip, "nested/song.gmsf", SONG);
                entry(zip, "other/deep/Song.GMSF", SONG);
                entry(zip, "invalid.gmsf", new byte[] {1});
                entry(zip, "huge.gmsf", new byte[MusicFiles.MAX_FILE + 1]);
                entry(zip, "README.txt", new byte[] {2});
            }
            byte[] archive = bytes.toByteArray();
            int firstData = 30 + "damaged.gmsf".length();
            check(archive[firstData] == damaged[0]);
            archive[firstData] ^= 1;
            List<String> results = importBytes(archive, "bundle.ZIP", root);
            check(results.size() == 7);
            check(results.get(0).contains("checksum"));
            check(results.get(1).contains("unsafe path") && results.get(2).contains("unsafe path"));
            check(results.get(3).endsWith("song (2).GMSF") && results.get(4).endsWith("Song (3).GMSF"));
            check(results.get(5).contains("Invalid song fixture") && results.get(6).contains("size limit"));
            File library = new File(root, "music-preview");
            check(new HashSet<>(Arrays.asList(library.list())).size() == 3);
            for (File song : library.listFiles()) check(Arrays.equals(SONG, Files.readAllBytes(song.toPath())));
            check(!new File(root, "outside.gmsf").exists());

            bytes.reset();
            try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
                for (int i = 0; i <= MusicFiles.MAX_ENTRIES; ++i)
                    entry(zip, i + ".gmsf", SONG);
            }
            try {
                importBytes(bytes.toByteArray(), "entries.zip", root);
                throw new AssertionError("Too many ZIP entries accepted");
            } catch (IOException expected) { check(expected.getMessage().contains("128 entries")); }
            try {
                importBytes(new byte[MusicFiles.MAX_ARCHIVE + 1], "oversize.zip", root);
                throw new AssertionError("Oversize ZIP accepted");
            } catch (IOException expected) { check(expected.getMessage().contains("size limit")); }
            check(root.list().length == 1 && library.list().length == 3);

            byte[] tileLayout = new byte[] {'G','T','I','L'};
            File layouts = new File(root, "tile-layouts");
            MusicFiles.Validator validator = payload -> Arrays.equals(payload, tileLayout) ? null : "Invalid layout fixture";
            check(MusicFiles.importTiles(new ByteArrayInputStream(tileLayout), "TRADE.gtiles", layouts, validator)
                    .equals("TRADE.gtiles"));
            check(MusicFiles.importTiles(new ByteArrayInputStream(tileLayout), "trade.GTILES", layouts, validator)
                    .equals("trade (2).gtiles"));
            try {
                MusicFiles.importTiles(new ByteArrayInputStream(new byte[] {1}), "broken.gtiles", layouts, validator);
                throw new AssertionError("Invalid layout accepted");
            } catch (IOException expected) { check(expected.getMessage().equals("Invalid layout fixture")); }
            try {
                MusicFiles.importTiles(new ByteArrayInputStream(tileLayout), "song.gmsf", layouts, validator);
                throw new AssertionError("Song extension accepted in the tile picker");
            } catch (IOException expected) { check(expected.getMessage().contains(".gtiles")); }
            check(layouts.list().length == 2 && library.list().length == 3);
        } finally {
            try (java.util.stream.Stream<Path> paths = Files.walk(dir)) {
                for (Path path : (Iterable<Path>) paths.sorted(java.util.Comparator.reverseOrder())::iterator)
                    Files.delete(path);
            }
        }
        System.out.println("Single-file, bounded ZIP, and tile layout import checks passed");
    }
}
