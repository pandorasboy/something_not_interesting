# Android shell evidence and integration boundaries

Input archive SHA-256 68757ba56651d89ecf587d0fa429194b83f9651dc0d56da295dbd5f6d18fe2a8. APK-relative paths are exact after stripping the descriptive ZIP wrapper. Prior asset staging inventory intentionally remains assets-relative. Original input bytes remain external.

Pinned web-port commit 6692a8ed6bda9864f9d63d3a6d07743b5d6e94be, analysis/osgt_403_android_shell.md (blob 315d0f6fa7756cc23774d88c73a31332557de8bb) documents earlier JADX 1.5.6 extraction, 14 top-level application classes and coroutine failures. Actual uploaded DEX analysis includes inner classes (63 definitions), 332 app declared methods and 29 native methods. ANDROID_APP_METHODS.tsv records descriptors, code offsets, lengths and code-unit hashes. ANDROID_SCOPED_CALLS.tsv records 353 direct invoke references in 15 selected methods, not a full call graph or runtime order. No DEX strings containing credentials or original method bodies exported.

| Android entry point | Observed direct calls | Integration boundary |
|---|---|---|
| AppRenderer.onDrawFrame | nativeUpdate at 73; nativeRender at 76; nativeOSMessageGet at 87 | existing native/web loop and platform messages |
| AppRenderer.onSurfaceChanged | nativeResize at 4; nativeSetWindow at 19 | canvas resize and GPU context ownership |
| AppRenderer.onSurfaceCreated | nativeSetWindow at 16 | renderer initialization |
| AppGLSurfaceView.onTouchEvent | nativeOnTouch(IFFI)V at 35 | compare web/pointer_input.js action, coordinate, finger mapping |
| AppGLSurfaceView.onPause/onResume | nativePause/nativeResume | visibility/focus lifecycle and audio |
| SharedActivity.onKeyDown/onKeyUp | nativeOnKey(III)V call sites | web/text_input.js and platform input |
| SharedActivity.get_clipboard/toggle_keyboard | Android clipboard and IME calls | browser clipboard/IME permissions and focus |
| Main.onCreate | System.loadLibrary at 74 and 79 | prior JADX reports shim and engine load order; string/register flow not re-proven |

Android resource table package com.rtsoft.growtopia, id 127; manifest package differs due to app modification. Resource IDs remain numeric in manifest metadata. PNGs are Android launcher/SDK/notification assets, not new in-game atlas replacements. Google Play billing (3.0.2), Tapjoy, AppsFlyer, Kotlin, Google services and Apache HTTP occur in Android shell or dependencies. No browser SDK integration is justified merely by bundled presence. Other SDK binary data and Kotlin payload semantics deferred. No changes to native or web-port branches.

META-INF/MANIFEST.MF lists 2,165 signed paths; all 126 supplied signed remainder files match and PKCS7 detached signature verifies against .SF bytes with certificate trust disabled. Earlier asset manifest path list hash matches all 2,036 signed asset paths. Available 1,487 asset files match byte-level SHA1 entries; audio bytes not rechecked here. Three lib/arm64-v8a files (libanzu.so, libgrowtopia.so, libosgtqol.so) excluded by user; contents not verified. No claim of trusted signer, full APK v2/v3 verification or exact APK container identity. Supplierconfig.json root location and asset path completeness relative to signed manifest are confirmed. Existing 265 resource gaps refer to item/runtime references, not missing files in that manifest.

### Batch 005 Android resource resolution (supersedes initial chunk-only checkpoint)

Dense resource table parsed: 143 type/config chunks, 3,052 configured entries, 385 unique IDs; 2,957 simple values, 95 complex entries and 189 map values structurally checked. All 111 file-backed paths resolve exactly to the 111 supplied res/ files; no unreferenced supplied res file. All five manifest resource IDs resolved (including default label Growtopia OSGT, mipmap icon in five density variants, Google Play services integer, backup/splits XML). No style/theme resolution or Android UI rendering claim. Five synthetic regression methods pass: binary XML, DEX bounds/checksum, JAR folded fields, resource table and metadata join. Full Java source decompilation remains deferred. Existing web renderer and platform adapters retained.
