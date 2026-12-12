# Batch 004 shader/config dependencies

Original shader containers have VSH/FSH magic, version byte 5, little-endian 32-bit interface hash, 16-bit uniform record count, length-prefixed ASCII uniform names followed by raw <BBHH> fields, 32-bit ESSL byte length, and one NUL terminator. Uniform metadata columns record raw fields; names and observed values support sampler/vector/matrix interpretation but native register semantics were not independently established.

Five matched shader programs: ColorFill (solid color), ColoredTexture (texture/tint/brightness/HSL/alpha discard), VertexColoredTexture (vertex tint), ColoredTextureAnzu (normalized width and texture/tint), NormalTexture (normal lighting/specular, brightness/HSL). Mesa compile/link succeeded for four unchanged pairs; temporary default fragment float precision resolves the fifth. The web GLES backend is a separate GLSL ES 3.00 premultiplied 2D pipeline, so the compatibility preamble is a test adaptation, not an applied renderer fix. No original shader source committed.

Separate supplierconfig.json is valid UTF-8 JSON with supplier keys vivo, xiaomi, huawei, oppo. Only vivo has an appid. Treat as Android vendor metadata; no browser consumer proven. Its APK-relative root location is assumed from the attachment, verify original listing if available. Do not expose this metadata as a login credential or use it to fabricate a provider connection.

Previous missing path counts unchanged (265). Source scans scoped; not a full runtime dependency graph. Browser context creation blocked; actual browser draw, font rendering, animation and shader parity remain pending. No APK bytes, original shader bytes, config bytes, or placeholder assets committed.
