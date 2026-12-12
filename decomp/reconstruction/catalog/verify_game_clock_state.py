"""Promote hash-pinned named game/clock state contracts by exact local replay.

Only the new fixture cases are rerun at consolidation; the complete pinned
native traces, read/write footprints, closure identities and compiled verdict
must match. Closure-only dependencies are never promoted implicitly.
"""
import hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import matrix_closure as mc
import game_state as gs
import clock_state as cs
import clock_family as cf
import renderer_state as rs
import renderer_extended as rext
import game_mutations as gm
import game_storage as gst
import game_respawn as gr
import json_index as ji
import renderer_family as rf
import short_geometry as sg
import short_geometry_retry as sgr
import renderer_wings as rw
import renderer_actions as ra
import renderer_timers as rt
import drones_captures as dc
import scrollbar_getters as sb
import renderer_cached_state as rcs
import short_fp as sf
import scarf_cape as sc
import renderer_clock_dependencies as rcd
import renderer_virtual as rv
import renderer_vectors_final as rvf
import draconic_cached as drc
import renderer_guards as rg
import tile_lifecycle as tl
import renderer_math as rm
import mechanical_dove as md
import world_list_removal as wl
import entity_list_reorder as el
import mystical_state as ms
import mystical_update as mu
import particle_lifecycle as pl
import particle_follow as pf
import particle_follow_dispatch as pd
import particle_ownership as po
import particle_destruction as pdes
import particle_init as pi
import particle_v2_state as pv2
import particle_active as pact
import particle_emission as pem
import particle_vector as pvec
import particle_constructor as pctor
import particle_vector_copy as pvc
import particle_settings_copy as psc
import particle_emission_array as pea
import particle_emission_203 as pe203
import particle_vector_growth as pvg
import particle_emitter_growth as peg
import particle_random_shrink as prs

PINS={
 "particle-vector-copy":(pvc,"ParticleVectorCopyModel::",2,
    "b1d4480fed5041e2f2fa1a72f3fff71bbf1bd36d768c87142ede8e432ee824c9",
    "f64f92e397f7154807eff146b135787655da17ab62b0f1b83342730f16e0c8bb",
    "6ce22175eff0664350049c015444607ebf68a324fc31ae363e4e50a65790ba88"),
 "particle-settings-copy":(psc,"ParticleSettingsCopyModel::",2,
    "3ed8dfb8a67ccb0134c348b7aa2934ddf95878f971e1a513793cf541e96f9e2e",
    "427e5ef1c9f5f3db07721d11daa1ce7e2df8eadd1cfca38cb5ded4416b442c80",
    "829f8db8fccb50d3e704c76240847ce5b5c0ab29d9539d99b459c5708831551a"),
 "particle-vector":(pvec,"ParticleVectorModel::",3,
    "f9191a4fa493213d57d47932262f96a3c9c32a2355b8df61aa6206c45a7aed50",
    "3c60b649c818a77561568b9408b12f705aad3ed5b80c98a4668bef802245e6c9",
    "fb52d168e83364e4692c9dccf9c6a141a6bd57fc0c88027b4a63cba19e7adb26"),
 "particle-constructor":(pctor,"ParticleConstructorModel::",1,
    "8c50c8f9e643bda8cb308444d39674e81485ed2445714ffefcc03210955caaab",
    "b059a00a7a1a6843f389845c9326d16e1826bb78a466548fcf48d35a9ff84251",
    "e053d427c2b8d50cf45058e47a05e24804907eb8244b46f535b722b6e97332d9"),
 "particle-emission":(pem,"ParticleEmissionModel::",1,
    "3c16035bb1afaff000fcae8cd47f294d2840fa1b8f77356eb91a72f861bf5959",
    "8ffd44d7e280b5c6f7b40065d14461d80a4b5ecc7ee6002e5b3311aa7f8718c5",
    "052d4499d27f5f9abc812ae3b40e7b786ba2dbc6f1817e2b2b774fa87f96edb6"),
 "particle-active":(pact,"ParticleActiveModel::",2,
    "194cddafbeb7fea6827a7196538b3438158b7c4cd8b5dc580fdeca40f588e5a4",
    "1a6a7d062d529affbb73e8edb47ffc2a006ce5863727a725b5bfa22487be2198",
    "8f1d6a5a9699865669f15479d05d90cf3cea8b033c82a46dd997615731f9b306"),
 "particle-v2-state":(pv2,"ParticleV2StateModel::",4,
    "5075fb210e3cc60ba78c2eda57cd30171fad53a54d277b2525665ff4c253af74",
    "d95db965d141dbc0251f9c7e916e89652d502b81df84cb6124d12baa0f9d4ad5",
    "da6d483e72804d98b03fe8a143553f35fd170f05b61025285e50b1a6ac2b554d"),
 "particle-init":(pi,"ParticleInitModel::",4,
    "e7d98f43c503bf331804f8c715530b8c0dce5a8416ee0cd8482e8e7bbc404757",
    "e739f28335f6a33dccc646920cd7ac599e94f3e552684060cb58c44a5f113f2b",
    "8b0ce753545741faab58d18900771582bad558aae3b8d362c08bd068fc45497c"),
 "particle-destruction":(pdes,"ParticleDestructionModel::",2,
    "bbc0e68fa2e263718e83741aed0f869c5edee5ff9c10f8b91e1390ee99dd4d6d",
    "4a884e140c595159134db4b20cabf92bcc9290e0f3038a0ca190b779b08d10ca",
    "3d454172462d1c68b6d598c2f3324b68ba3744cf9639f4232a0c6369fef6f955"),
 "particle-follow":(pf,"ParticleFollowModel::",3,
    "11a0d6d7a07aaf4af497fb5a37b2dde87214a2d1cd48b23f369df4619db7f6fe",
    "3732668d42bd88375c08c823adad34018c53426981000e7c0b15f27e6e096c27",
    "80669a7b640f11dac8426d49068884f6366af07a1d3549c97a38c191bc87e146"),
 "particle-follow-dispatch":(pd,"ParticleFollowDispatchModel::",1,
    "9ed1e4201de45d16ba096f75c7b6c54d0fef644481f2b591da37b7e04005efd0",
    "6b31f87178a5f3c07f322fd0bd1db2a49bfd16274413a76da59dcb5bc8c35d1b",
    "4089492d6b665827ba9fc258f295289381c98bf4170ba145741caab2c4e91349"),
 "particle-ownership":(po,"ParticleOwnershipModel::",2,
    "8d8edc557d6a745bec0f9ee774c3faf8f57f0fdd11a377fc37af218807f8e390",
    "484f6129cd4f430727761d3862b3e95ef4c67eede04d8a673e7ae3c9620f5cb6",
    "550012b323510c238fa880e64f48d5ba582d0cb362778620070c8eeaa8cc65a9"),
 "particle-lifecycle":(pl,"ParticleLifecycleModel::",3,
    "58cabfe9e2397252b8d11bd3db42cdb6a5d4ad2d3cf4d0d35c2888e18b4457f9",
    "c0673f5f0b92a08ec486458336a177050b2f0f7d6f0b845536a7a08ace9bdfc0",
    "83efb8a7a52518f9b2fd8fbaa447588e250569f6f559f7e7852ecd289a05f1cd"),
 "mystical-update":(mu,"MysticalUpdateModel::",5,
    "b6abf2f83ddfccf1a1d2c4c1f7c300ff9e22bd2213702570d5a678c74069449b",
    "87af064f051d3a02434a76fa253e37cbff1f8fb92f79719aaddc83bc40573251",
    "b555ec5cd9bfd7ab266125c720b2d1efb559c7571ac634ccf69c67a92b95ddf6"),
 "mystical-state":(ms,"MysticalStateModel::",3,
    "ea998f14ed1b12488e3324a5e10c8211bd96d97ac957c571ca5832f7e307aba4",
    "3d0fa3b977ced7d38211f1ee76cf42c7973950a6f4d9341d2fa99fdf63689911",
    "4cdbb384d5a4b792fffac3bcf4f2af37384582fc6a4db4312ba1100b4185c99e"),
 "entity-list-reorder":(el,"EntityListReorderModel::",5,
    "e8ece89506d9421e8e757600e7a857eb1f6b5d9fbcd839ac8d62b8bc5220f537",
    "395b0576afbbdef8d5e4a54641a6c955b45df7b21aedc999c4240a271be79bd6",
    "64ea1e3c5a85c86318ca5a80aae331521a37454ef80bf7aaeea75050646e0c6d"),
 "world-list-removal":(wl,"WorldListRemovalModel::",13,
    "ab9e9403b7e59bda10b0b16265ccd151ed59dc4c123d7d86482f4dfc21bc9202",
    "664f742fce0839f801dbe840b28906d31d5d6062c1a75c11775ea3bc3b0a70a1",
    "3b4adeb38594e5a5a7796d5263b08a53d850eb960f56f980dc1a2cf80baae799"),
 "renderer-math":(rm,"RendererMathModel::",4,
    "075b39286d419e1dccd19a813e1e777470334cc59120a32ea3235309d3e8ad98",
    "266c940136415c9665328c0d0f7727616cc7ea329e7eb8b1c84681df80850169",
    "07eaeb2d17db4b2ff51cdcb153b6753c8bfb95103ac49db36dcd4c1ffe0c9216"),
 "mechanical-dove":(md,"MechanicalDoveModel::",1,
    "b20a1a49da8efc198400653442efde717b96c6453c41af0d460dfd65d4fb877b",
    "8821ff34f96e7aff50683130fe4fe23c277d9f8252c308c20edd3bc10483cd9b",
    "63892eb267b365fc59e7bf64dee0fd706cf6027c4d60d770ad95d87055028ab2"),
 "tile-lifecycle":(tl,"TileLifecycleModel::",2,
    "ad7d5e2188d4a8c254a1fa42f06144668b781b5be5cb538875f2c9aa5d13fc8e",
    "f179c00e440b1f524120c067970f075e172908f03cbd68719b24884cc0494c55",
    "d937d94bcf28c5d517d353950d6260cdcc9d9b261a10b51371f342a05c44272a"),
 "renderer-guards":(rg,"RendererGuardsModel::",2,
    "14976bd4e07c926f59a86d2de09aa965972db27076a166d79aaba431f381bf54",
    "f1d3fb91937b5049064dd22e241fd00f2d311518d5878194736f661dbef09603",
    "ca376f4747e6ba1b671e7b955ed26492283526bb6696d2c32b0fc3d034d4d16d"),
 "renderer-vectors-final":(rvf,"RendererVectorsFinalModel::",5,
    "4b43c1f5c8c945b3468f83ef09823230176d55cb3154f3142e60c9de31684a21",
    "e6e183d080a09f7a4f12be918ac84c9772975e5e11a671236ec2ff27dd140ac7",
    "76d37decee921db2b60a88ce6f7054df38570d316ae59e175daa24ebfdb24f01"),
 "draconic-cached":(drc,"DraconicCachedModel::",2,
    "62c4552f3c52af0eff809cf6a05f2b1cc28ba61807e43d70934e9f1f14bac9ec",
    "974a70cd5b4d2084a7a653f1e04d989d9910e5f1a2f844c1d14c42313d114c11",
    "7f95209204736434ffa97e24752b5a4f1d40e11645ac0a1d93cfdbaf4a10eb3a"),
 "renderer-virtual":(rv,"RendererVirtualModel::",7,
    "3153b7e05f638030677eb556ae30c0dcf5e131cc0cd54d0cac7c788ae7f3aaa1",
    "3a62c381777945db7be1568e33f7a5b4426b8aee2dd115b3adaa639170251501",
    "90e380663b56ac5f61f2c43bd2e4a586870554d66c36226395588d9fe7581e65"),
 "renderer-clock-dependencies":(rcd,"RendererClockDependenciesModel::",5,
    "35615763d32cdf1b6dff1aa619fd962025d2555b85508c9035a6f4671193d950",
    "77ea910a82ed81768d7bd48385acc9e5e29a2d9f8abf2e3c47c93240570a75d4",
    "605bbe80be9b459135b206959d4ff02083570d802fe9af446e12e2a45aa1e0e2"),
 "scarf-cape":(sc,"ScarfCapeModel::",4,
    "5112bd61c5de674716660271e48c9d4c6392906a2872088be0a56d4c73a5ce37",
    "6a434068e4c199ed13f7a57199d5dcc4aae3f4fb9a5308b9e8c3e276eae32222",
    "234597caf7137b31019fb57aaf586a7e005ab9742add2e76df292f256a7f72cf"),
 "renderer-cached-state":(rcs,"RendererCachedStateModel::",6,
    "f556d0c22098c3150c1efa5a80f7279bc14da933addcf9412d1ef4dd5c9b1d39",
    "dbc2960df0d30cd16c570673e7056ad4f0341a4a31aafcf0182dc3cfabcb9162",
    "4c62653a7a55794921cc2c8386bb57474ccdfdfc92a0b2165a15872a60ec1cde"),
 "short-fp":(sf,"ShortFpModel::",2,
    "08d5e4c516c5abe57eb3b0aef76d0c6d9fd0e469ac1fc8121cf43cb2c8ef0295",
    "6d71e7bd35182b003639478e657bc53488cd0023a86722484a8c9d7b4e929439",
    "74eb5f166c19456101842974c20e6409b78f19e30ee0d27f6efcbf61d127004e"),
 "scrollbar-getters":(sb,"ScrollbarGetterModel::",2,
    "0569f1fed17328a3f757e741122534998f90a9c0c27c27a2dfeafc464c7f3691",
    "3b8797a8e5dd50a6e3baf3a4c3b4f2032031ed4d1f2b376922e93fa54310c9e6",
    "55bbe1e5d97e1d690c02f2091007420b98cc7e413b3b03e7753ea3f28262419e"),
 "renderer-timers":(rt,"RendererTimersModel::",7,
    "c31183fc9c2ea2b9b670b658b0fa420913347e89cd1804a5ec24e77a8e0eb12f",
    "a701cb39148beadbe10d0fe6a1a17fffc898d726995bf6b36ef54c37346408b1",
    "73e56cc8db67f76f331529e9111a8290d6e1a7ccb3a3bfac0723719b994dc71d"),
 "drones-captures":(dc,"DronesCaptureModel::",2,
    "0c520d954a5bd9f45d340946c53167b843c413e17d403ffddbf915d789e422fe",
    "8a98f9e355cafbdb1aaa4f77a906575190c0b15dcce2235a0812fdff39dfd84e",
    "634b4f083eaf8b5f3179643339ee7bb2a0c3a425af723e3a573e7ca9e1afcc6c"),
 "renderer-actions":(ra,"RendererActionsModel::",7,
    "09ac1113ca4eeb510b5abc2c6c9cd5c66c6f85368c9b9d8c354ab8a351ac107e",
    "a81cddb975debf489cd49ea66153f9e24fc68e10918e9c71b5b877fe03c5b14b",
    "cc48bfb3b95d1bd033edfa2e9a6cc677167c4edfeaee40511f1f628d5f2d8501"),
 "renderer-family":(rf,"RendererFamilyModel::",24,
    "73a01854359da23d717ee46dac1cbc214448c434fd97bf9d295107e04c17ef5f",
    "62845426e3c1fc9bca47b4a3478e49b70d9baa8e03c5fa9730fac2862f0a4b4d",
    "173684057c230c80896f5a4c3046a56747c0fb8898f85365b19c1c52f46969e1"),
 "short-geometry":(sg,"ShortGeometryModel::",8,
    "7d4eb63f77ea7d07042f97fd2554e3ff6dd645165f13982dbd627f4887c9816e",
    "ba53f867e9f5d2cf6709aee53ff9c803764aaf0a6ba51ea81d9e9e7b86a3a9bc",
    "8ce867788f70e7a30c82937d59402b94698f297916867c70c4493bc2849f2583"),
 "short-geometry-retry":(sgr,"ShortGeometryModel::",3,
    "c8f250f490e9f1a300938ffcddaf78c467d09a308b5dfb904fb7a2b7d3b02508",
    "1a29071fffe55b7bf6abc083cd169687b4d7088c6c0e571044a435468d13378b",
    "6fa5e6e47a6f69803e540eb9aa4602aad8b68ff2e84e19afad9e64352968efb1"),
 "renderer-wings":(rw,"RendererWingsModel::",17,
    "913a15bad06ebb6c37a402b396cc5dde3e1a7c8cd239af6ace033bc0eb56cf6f",
    "8182f5711b946acde1ee19ec3c480b1bad9d25a787f2ad17e1431ae0c708fc7c",
    "60f28b1ab38b10c8baacfb6b13d402a0f648b801927df5b5f8dfad6b47afcdac"),
 "game-respawn":(gr,"GameRespawnModel::",5,
    "062a990e62a740683d27c2f86f63df2bb0cdfe34106472c9cd74bd33da21f377",
    "9786a2c7611882672835c1b3b4f58f82642485ebf7f525f2a917fc61e3d930d1",
    "50e5b9bd4d4e072dffbcda9960db6c3361935ff494605faacb543711aea9227f"),
 "json-index":(ji,"JsonIndexModel::",6,
    "764f2d6669679768460699f73edb5574c4d84cb06554f139afc14e6561232992",
    "4b820c53e45437881cebf19c1b242c5b1152f3afdab3af1e6753aadd34caa05c",
    "f4d9b32bedeb3a108c443bb608f230488296b4b0fc11fcd718b2924b945e929c"),
 "game-mutations":(gm,"GameMutationModel::",5,
    "3b750dc54d6c8fd436cb6f3336998b981899210ca77c13daa50b60b5ac1e7742",
    "19be754fbf4491fe6351b13ae8e471706c37e3a0c24b0da7431367d489e5f883",
    "35a9ad27ca849fc19a3daa95cc87f9c3107b5d9a7c65d5db4f8f65f1075fb81c"),
 "game-storage":(gst,"GameStorageModel::",5,
    "a8aad1d574adb9c0ef68b1ba55165f92a2ae808f3f033de3a4247f4c310eca7c",
    "77b114964f8cbf196e9702a9014ac14940be3d6aae77bbc3fdc35eea5a3e9092",
    "7d653e47fe24798bb573963a9b1472615ea2267eb807afb773fcd0cc036c1c26"),
 "renderer-state":(rs,"RendererStateModel::",8,
    "0145e3608b291bebdc96837343291934ec2e7aa7c21979b96fe03e3459be1f9d",
    "85271aeb542f209748f2252e9956743967853d287c1df3aa7e5192e861e48218",
    "09fe8508718fdf29c56236a136702c58c65a48814dcfcbb4026bff84a4dc2503"),
 "renderer-extended":(rext,"RendererExtendedModel::",5,
    "3ba609d8aab822948306f1f7c3398c8db17a4098f5e881a366234f2b8850492b",
    "2b57cd9240a4df364d45db8c7c8cc0f72da634c1d6d78b5c0e5606a7effc9a9d",
    "706908d25f66b6a31634e5878f51efd76ee813d61d0275491c4b95671af55136"),
 "family":(cf,"ClockFamilyModel::",10,
    "81bd427799df9703f41bbcbda2afc787d79a68d85bd2c5d37f6c9e9db46a40f0",
    "f929d8e7efffef0420454571c38095d7fe807c40ccdf0f3a44c9959e6e33042d",
    "4cb7388255ecf97618b861d3896e21cbf996d820df73450318af518abb9cd96d"),
 "game":(gs,"GameStateModel::",8,
    "03fb19b112c86f936851fe089307184eac60bbd1e804ce8296959b07c668e27d",
    "7ce7be241de13cee1fa4d557dae484ca45d5f706d34843f44f4476fd301ce9f7",
    "40f161bd023e7ce0209bcd546d0b7631c1e7ad6d1f64bc3c11764701fcb58929"),
 "clock":(cs,"ClockStateModel::",24,
    "05c85140f52f56a0a2d167f428f4e127cd2821cbe064ea650e24f254e5ad236d",
    "f96e99364fb1537a7ae4ff6b8c02206cb9bcfb3377556cd20bc26555d8b4325a",
    "330bc0df87ce74ae62524cb9180eaa12d0a7db7fc9341d8e92ebd56f75b9d8e9"),
}

def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw

def verify(data,text,symbols,batch,names,base,machine_rows,kind):
    mod,prefix,count,eh,fh,ch=PINS[kind]
    stem=kind if kind.startswith(("renderer-","short-geometry","short-fp","scarf-cape","draconic-cached","tile-lifecycle","mechanical-dove","world-list-removal","entity-list-reorder","mystical-state","mystical-update","particle-lifecycle","particle-follow","particle-follow-dispatch","particle-ownership","particle-destruction","particle-init","particle-v2-state","particle-active","particle-emission","particle-vector","particle-constructor","particle-settings-copy")) or kind in ("game-mutations","game-storage","game-respawn","json-index","drones-captures","scrollbar-getters") else "clock-family" if kind=="family" else kind+"-state"
    report=json.loads(pinned(batch/(stem+"-evidence.json"),eh))
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==mod.CATALOG
    assert report["inspection_artifact"]==mod.INSPECTION
    if kind=="particle-settings-copy":
        assert report["copy_artifact"]==psc.COPY_EVIDENCE and report["assignment_artifact"]==psc.ASSIGN_EVIDENCE
    rejected={0xa635dc,0xa6361c,0x17601d8} if kind=="short-geometry" else set()
    assert len(report["rejected"])==len(rejected) and {r["va"] for r in report["rejected"]}==rejected
    if kind in ("renderer-state","renderer-extended"):assert report["previous_inspection_artifact"]==mod.PREVIOUS
    if kind in ("game-storage","game-respawn"):assert report["clock_inspection_artifact"]==mod.CLOCK
    if kind in ("game-respawn","json-index"):assert report["previous_inspection_artifact"]==mod.PREVIOUS
    cases=64 if kind=="short-fp" else 32
    assert report["native_cases"]==count*cases and mod.CASES==cases
    evidence={r["va"]:r for r in report["models"]}
    assert len(report["models"])==len(evidence)==count and set(evidence)==set(mod.ROOTS)-rejected
    verdict_stem={"renderer-cached-state":"renderer cached-state","short-fp":"short FP","particle-vector-copy":"vector copy","particle-settings-copy":"settings/emitter"}.get(kind,stem)
    boundary_word="conditional " if kind in ("renderer-math","mechanical-dove","world-list-removal","entity-list-reorder","particle-follow","particle-ownership","particle-destruction","particle-constructor") else ""
    assert pinned(batch/"compiled-native-result.txt",ch).decode().strip()==f"{count} independent {verdict_stem} models, {count*cases} {boundary_word}native/compiled comparisons"
    lines=pinned(batch/(stem+"-fixtures.txt"),fh).decode().splitlines()
    assert lines[0]==f"gt403-{stem}-v1" and len(lines)==1+count*cases
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert va in evidence and 0<=seed<cases and (va,seed) not in fixtures
        fixtures[va,seed]=vals
    image=mc.Image(data);assert not image.textrel
    if kind=="renderer-vectors-final":
        mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
        starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
        binding=rvf.receiver_proof(image)
        assert json.loads(json.dumps(binding))==report["receiver_binding"]
    elif kind=="renderer-virtual":
        mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
        starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
        binding=rv.receiver_proof(image)
        assert json.loads(json.dumps(binding))==report["receiver_binding"]
    elif kind=="scrollbar-getters":
        mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
        starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
        binding=sb.receiver_proof(image)
        assert json.loads(json.dumps(binding))==report["receiver_binding"]
    elif kind=="drones-captures":
        binding=dc.static_proof(image)
        assert json.loads(json.dumps(binding))==report["table_binding"]
    else:
        binding=gs.global_binding(image);assert binding==report["global_binding"]
        assert binding["symbol"]["name"]=="g_pApp"
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    if kind=="tile-lifecycle":
        assert json.loads(json.dumps(tl.tile_binding(image)))==report["tile_binding"]
    result={}
    for va,r in evidence.items():
        a=va+base;name,op=mod.ROOTS[va];size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==cases
        assert r["model"]==prefix+name and {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size)
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        assert len(r["case_evidence"])==cases
        objects=set();callbacks=set();uses_app=False;uses_immutable=False
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=mod.fixture(image,va,raw,op,seed,binding)
            assert vals==fixtures[va,seed],(hex(va),seed,"fixture")
            assert json.loads(json.dumps(actual))==e,(hex(va),seed,"native evidence")
            if e["bias"]+gs.GOT in e["reads"]:uses_app=True
            if kind=="family":
                # Family v1 explicitly asserts empty TLS and immutable reads
                # inside fixture(), and its pinned schema omits both fields.
                assert "tls" not in e and "immutable" not in e
            elif e["tls"]:objects.add("synthetic_TPIDR_EL0_guard_0x28")
            for bind in e["bindings"]:
                if bind["kind"]=="defined_plt":
                    objects.add("defined_PLT:"+bind["symbol"])
                else:
                    assert bind["kind"]=="import_plt" and kind in ("renderer-math","mechanical-dove","world-list-removal","entity-list-reorder","particle-follow","particle-ownership","particle-destruction","particle-constructor","particle-vector-copy","particle-settings-copy")
                    allowed={"sin","sinf","cosf"} if kind=="renderer-math" else {"free"} if kind in ("world-list-removal","particle-ownership","particle-destruction") else {"malloc"} if kind in ("particle-follow","particle-vector-copy") else {"malloc","memcpy"} if kind=="particle-settings-copy" else {"malloc","memset"} if kind=="particle-constructor" else {"malloc","free"}
                    assert bind["symbol"] in allowed
                    callbacks.add("synthetic_"+bind["symbol"]+":exact_JUMP_SLOT:"+hex(bind["slot_va"]))
            if kind in ("renderer-math","mechanical-dove","world-list-removal","entity-list-reorder","particle-follow","particle-ownership","particle-destruction","particle-constructor","particle-vector-copy","particle-settings-copy"):
                events=e["math_import_events" if kind=="renderer-math" else "heap_import_events"]
                imports={b["branch_va"]:b for b in e["bindings"] if b["kind"]=="import_plt"}
                assert {ev["plt"] for ev in events}==set(imports)
                assert all(ev["symbol"]==imports[ev["plt"]]["symbol"] and ev["synthetic_return"] in e["trace"] for ev in events)
            if kind=="world-list-removal":
                if events:
                    assert e["fde_dependency"]==wl.fde_proof(image)
                    assert e["fde_dependency"]["body_sha256"]=="1087dbf81d644f51e89b906f0df90a7fb3e24e4bb44ac33e643c492aefe734b2"
                    assert all(ev["response"] is None for ev in events)
                    objects.add("exact_nonexported_FDE_unlink_0x1785748")
                else:assert e["fde_dependency"] is None
            if kind=="entity-list-reorder":
                expected=[]
                if events:
                    assert events[0]["symbol"]=="free" and events[0]["response"] is None
                    expected.append(wl.fde_proof(image))
                    objects.add("exact_nonexported_FDE_unlink_0x1785748")
                    if len(events)==2:
                        assert op<4 and events[1]["symbol"]=="malloc" and events[1]["argument"]==24
                        expected.append(el.insert_proof(image))
                        assert expected[-1]["body_sha256"]=="e2b6601fd06bae532b04d276a749cdbbe4bf517e00c301f30a76ca3515ebc55e"
                        objects.add("exact_nonexported_FDE_insert_0x178572c")
                    else:assert len(events)==1
                assert e["fde_dependencies"]==expected
            if kind in ("particle-follow","particle-follow-dispatch"):
                concrete=op if kind=="particle-follow" else seed%3
                manager,invoker,_,size=pf.SPECS[concrete]
                fde=pf.code_pointer_proof(image)
                assert e["fde_dependencies"]==[fde[manager],fde[invoker]]
                objects.add("exact_constructor_FDE_manager:"+hex(manager))
                objects.add("exact_constructor_FDE_invoker:"+hex(invoker))
                if kind=="particle-follow":
                    assert len(events)==1 and events[0]["symbol"]=="malloc" and events[0]["argument"]==size
                    assert manager not in e["trace"] and invoker not in e["trace"]
                else:
                    assert manager not in e["trace"] and (invoker in e["trace"])==bool(e["invoked"])
                    objects.add("concrete_follow_invoker_tail_dispatch_no_arbitrary_callback")
            if kind=="particle-ownership":
                assert e["selector"]==json.loads(json.dumps(po.selector_proof(image)))
                assert all(ev["symbol"]=="free" and ev["response"] is None for ev in events)
                objects.add("bounded_two_shared_ptr_vectors_nonterminal_release")
                if e["bias"]+po.GOT in e["reads"]:objects.add("synthetic_zero_or_nonzero_uninvoked_pthread_create_selector")
            if kind=="particle-destruction":
                assert e["selector"]==json.loads(json.dumps(po.selector_proof(image)))
                assert e["vtable"]==json.loads(json.dumps(pdes.vtable_proof(image)))
                assert all(ev["symbol"]=="free" and ev["response"] is None for ev in events)
                objects.add("exact_ParticleV2_primary_vtable_restore")
                objects.add("nested_settings_nonterminal_shared_release")
                if op==1:objects.add("bounded_reverse_array_cookie_element_destruction")
            if kind=="particle-init":
                assert e["switch_proof"]==json.loads(json.dumps(pi.table_proof(image)))
                assert e["switches"]==int(e["selected"]!=0xffffffff and seed<28)
                objects.add("exact_1395_entry_immutable_relative_jump_table_28_selected_types")
                if op:objects.add("first_inactive_or_minimum_signed_priority_under_9999")
                if op==1:objects.add("finite_color_offset_post_init")
                if op==3:objects.add("handle_index_and_generation_update")
            if kind=="particle-v2-state":
                if op<3:
                    assert e["selector"]==json.loads(json.dumps(po.selector_proof(image)))
                    objects.add("bounded_initialized_ParticleV2_settings_vector_clear_nonterminal_release")
                    if e["bias"]+po.GOT in e["reads"]:objects.add("synthetic_zero_or_nonzero_uninvoked_pthread_create_selector")
                    if op==2:objects.add("bounded_first_inactive_or_minimum_byte_priority_particle_pool")
                else:objects.add("finite_nonaliasing_2D_cross_product_original_3D_local_closure")
            if kind=="particle-vector":
                if op<2:
                    assert e["selector"]==json.loads(json.dumps(po.selector_proof(image)))
                    objects.add("initialized_in_capacity_shared_pointer_vector_nonterminal_retain_release")
                    if e["bias"]+po.GOT in e["reads"]:objects.add("synthetic_zero_or_nonzero_uninvoked_pthread_create_selector")
                else:
                    assert e["switch_proof"]==json.loads(json.dumps(pvec.table_proof(image)))
                    objects.add("exact_even_paintball_color_IDs_original_relative_table_no_logging")
            if kind in ("particle-vector-copy","particle-settings-copy"):
                assert e["selector"]==json.loads(json.dumps(po.selector_proof(image)))
                if e["bias"]+po.GOT in e["reads"]:objects.add("synthetic_zero_or_nonzero_uninvoked_pthread_create_selector")
                if kind=="particle-vector-copy":
                    assert len(events)<=1 and all(ev["symbol"]=="malloc" and ev["argument"] in (16,32,48,64) for ev in events)
                    objects.add("fresh_bounded_shared_pointer_vector_copy_nonterminal_retain")
                else:
                    assert events and events[0]["symbol"]=="memcpy" and events[0]["memory_size"]==85
                    assert events[0]["site"]==(0xeb229c if op==0 else 0xe04194)
                    assert events[0]["response"]==events[0]["argument"] and events[0]["source"]!=events[0]["argument"]
                    assert all(ev["symbol"]=="malloc" and ev["argument"] in (16,32,48,64) for ev in events[1:])
                    assert len(events)<=3 if op==0 else len(events)==1
                    objects.add("exact_disjoint_85_byte_memcpy_contract")
                    objects.add("fresh_bounded_settings_vectors" if op==0 else "initialized_in_capacity_emitter_vector_assign_nonterminal_release")
            if kind=="particle-constructor":
                assert e["vtable"]==json.loads(json.dumps(pctor.vtable_proof(image)))
                assert [ev["symbol"] for ev in events]==["memset","malloc","memset"]
                assert [ev.get("memory_size") for ev in events]==[65,None,128]
                assert events[1]["argument"]==128 and events[2]["argument"]==events[1]["response"]
                assert events[0]["argument"]==gs.OBJ+0x1f8
                assert all(ev["response"]==ev["argument"] for ev in (events[0],events[2]))
                objects.add("exact_Particle_and_ParticleV2_primary_address_points")
                objects.add("fresh_128_byte_owned_array_and_two_exact_synthetic_zero_fill_contracts")
            if kind=="particle-emission":
                assert e["switch_proof"]==json.loads(json.dumps(pem.table_proof(image)))
                assert e["switches"]==1+seed%3 and len(e["selected"])==e["switches"]
                assert e["trace"].count(pem.TARGET)==e["switches"]
                assert all(0<=i<1+seed//3%4 for i in e["selected"])
                objects.add("positive_count_actual_type_477_emission_original_AddV2_and_reset")
                objects.add("exact_large_body_guarded_0x8000_stack_and_immutable_switch_arm")
                objects.add("bounded_particle_pool_no_allocation_RNG_or_special_exit")
            if kind=="particle-active":
                if op==0:
                    objects.add("initialized_app_finite_particle_linear_update_frame_timing_and_expiry")
                    objects.add("empty_curve_vectors_and_null_follow_pointer_no_rng_or_texture_callbacks")
                else:
                    assert e["switch_proof"]==json.loads(json.dumps(pi.table_proof(image)))
                    assert e["switches"]==int(seed<28)
                    assert (e["selected"]==0xffffffff)==(seed==28)
                    objects.add("actual_pet_emitter_selection_initialization_and_target_position_no_saturated_nonzero_path")
            if e.get("immutable") and not (kind=="short-fp" and op==0):uses_immutable=True
            if kind=="mystical-update":
                assert e["metadata"]==json.loads(json.dumps(ms.receiver_proof(image)))
                assert e["cast_count"]==(0 if op<2 else 2 if op==4 else 1)
                if op>=2:
                    objects.add("exact_concrete_MysticalBow_State_public_zero_offset_AvROState_RTTI")
                    objects.add("existing_key_nonterminal_retain_release_no_allocation_or_destruction")
                    if e["bias"]+ms.PTHREAD_GOT in e["reads"]:objects.add("synthetic_pthread_create_selector_atomic_or_nonatomic_retain_release")
                if op in (0,1,3,4):objects.add("unseated_unrotated_finite_hand_and_arrow_geometry")
                if op>=2:objects.add("active_punch_arrow_pre_trigger_no_emission")
            if kind=="mystical-state":
                assert e["metadata"]==json.loads(json.dumps(ms.receiver_proof(image)))
                objects.add("exact_concrete_MysticalBow_State_public_zero_offset_AvROState_RTTI")
                if op==2:objects.add("existing_signed_key_two_node_bucket_no_insertion_or_destruction")
                if op==2 and e["bias"]+0x1dfad80 in e["reads"]:objects.add("synthetic_nonzero_uninvoked_pthread_create_selector_atomic_retain")
            if kind=="renderer-vectors-final":
                for metadata in e["metadata"]:
                    assert metadata==json.loads(json.dumps(binding["receiver"]))
                    objects.add("exact_constructor_bound_primary_vtable:"+metadata["owner"])
            if kind=="renderer-virtual":
                for metadata in e["metadata"]:
                    assert metadata in json.loads(json.dumps(binding["receivers"]))
                    objects.add("exact_constructor_bound_primary_vtable:"+metadata["owner"])
            if kind=="tile-lifecycle":
                assert e["metadata"]==report["tile_binding"]
                if e["bias"]+tl.GOT in e["reads"]:
                    objects.add("synthetic_initialized_g_soffset:"+hex(e["metadata"]["target_va"]))
            if kind=="renderer-clock-dependencies":
                for metadata in e["metadata"]:
                    assert metadata==rcd.avatar_binding(image)
                    objects.add("synthetic_initialized_avatar_renderer_pointer:"+hex(metadata["target_va"]))
            if kind=="short-fp" and op==0:
                assert e["code_literal"]["classification"]=="exact_executed_root_literal"
                assert e["code_literal"]["site"] in e["trace"] and e["code_literal"]["va"] not in e["trace"]
                objects.add("exact_root_scoped_executable_literal:"+hex(e["code_literal"]["va"]))
            if kind in ("renderer-extended","game-storage","renderer-family","renderer-wings","scarf-cape","renderer-vectors-final"):
                for static in e["static_descriptors"]:
                    assert static["classification"]=="synthetic_initialized_writable_descriptor"
                    assert static["va"] in mod.STATIC
                    objects.add("synthetic_initialized_writable_descriptor:"+hex(static["va"]))
            if kind=="scrollbar-getters":
                for metadata in e["metadata"]:
                    assert metadata in json.loads(json.dumps(binding))
                    objects.add("exact_factory_bound_primary_vtable:"+metadata["component"]["owner"])
                objects.add("initialized_null_or_exact_factory_receiver_disjoint_output")
            if kind=="drones-captures":
                assert e["metadata"]==[json.loads(json.dumps(binding))]
                objects.add("synthetic_initialized_writable_table_pointer:"+hex(binding["va"]))
                objects.add("valid_nonaliasing_captured_pointers_and_table_index_0_7")
            if kind=="renderer-actions":
                for metadata in e["pointer_addresses"]:
                    assert op==4 and metadata["classification"]=="writable_image_address_only" and metadata["va"] in mod.STATIC
                    rec=rext.static_provenance(image,metadata["va"]);rec["classification"]="writable_image_address_only"
                    assert json.loads(json.dumps(rec))==metadata
                    objects.add("writable_image_address_only:"+hex(metadata["va"]))
            if kind in ("short-geometry","short-geometry-retry"):
                for metadata in e["metadata"]:
                    if metadata["classification"]=="synthetic_initialized_writable_scalar_binding":
                        assert op in (4,5,10) and metadata==mod.data_binding(image,metadata["got_va"],8 if op==10 else 4)
                        objects.add("synthetic_initialized_writable_scalar_binding:"+metadata["symbol"]["name"])
                    else:
                        assert op==7 and metadata["classification"]=="synthetic_initialized_writable_coordinates"
                        assert json.loads(json.dumps(mod.static_proof(image,metadata["va"],metadata["size"])))==metadata
                        objects.add("synthetic_initialized_writable_coordinates:"+hex(metadata["va"]))
            if kind=="game-respawn":
                for metadata in e["metadata"]:
                    if op in (2,3):
                        assert metadata["classification"]=="synthetic_initialized_static_guard" and metadata["va"]==mod.GUARD
                        objects.add("synthetic_initialized_static_guard:"+hex(metadata["va"]))
                    else:
                        assert op==4 and metadata==mod.message_binding(image)
                        objects.add("synthetic_writable_timer_binding:"+metadata["symbol"]["name"])
            if kind=="json-index":
                for metadata in e["metadata"]:
                    if "slot" in metadata:
                        assert op in (4,5)
                        objects.add("exact_primary_vtable:"+metadata["owner"])
                    else:
                        assert metadata["classification"]=="synthetic_initialized_static_fallback"
                        assert metadata["va"]==mod.FALLBACK and metadata["guard"]==mod.GUARD
                        objects.add("synthetic_initialized_static_fallback")
        if uses_app:objects.add("synthetic_initialized_g_pApp")
        if kind=="game" and op==7:objects.add("synthetic_valid_item_vector")
        if kind=="family" and op==4:objects.add("synthetic_preallocated_hood_child_nonnull")
        if kind=="family" and 5<=op<=8:objects.add("synthetic_valid_disjoint_vector_storage")
        if kind=="renderer-state":
            if op<=4:objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op in (5,6):objects.add("cached_single_node_bib")
            if op==7:objects.add("fresh_npc_timestamp")
        if kind=="renderer-extended":
            if op in (0,1):objects.add("bounded_inline_clothing")
            if op in (1,3):objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op==4:objects.add("action_4_only_no_virtual_call")
        if kind=="game-mutations":
            objects.add(("empty_particle_collection","transmutation_disabled","nonzero_disguise_only",
                         "no_new_dance_transition","inactive_wing_lookup")[op])
        if kind=="game-storage":
            if op<=1:objects.add("valid_disjoint_preallocated_vector_capacity")
            if op==1:objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op in (2,3):objects.add("unrotated_nonaliasing_finite_hand_coordinates")
            if op==4:objects.add("empty_or_single_node_cached_map_no_insertion")
        if kind=="game-respawn":
            if op<=1:objects.add("no_linked_avatar_and_empty_particle_collection")
            if op in (2,3):objects.add("initialized_exact_matching_single_node_punch_cache")
        if kind=="json-index":
            if op in (2,4):objects.add("valid_bounded_array_storage")
            if op in (3,5):objects.add("empty_object_tree_only")
        if kind in ("renderer-family","renderer-wings"):
            objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if kind=="renderer-family":
                if op==4:objects.add("initialized_renderer_byte_0x125")
                if op==15:objects.add("bounded_selected_frame_storage")
                if op==16:objects.add("no_linked_avatar")
            else:objects.add("valid_disjoint_preallocated_vector_capacity")
        if kind in ("short-geometry","short-geometry-retry"):
            if op<4:objects.add("disjoint_mat3_mat4_upper_left_storage")
            if op==6:objects.add("valid_bounded_sentinel_list")
            if op==8:objects.add("valid_nonoverlapping_strided_matrix_storage")
            if op==9:objects.add("valid_bounded_pixel_rows_pitch")
        if kind=="renderer-actions":
            objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op in (5,6):objects.add("pre_dance_trigger_idle_timer_at_most_5000_ms")
        if kind=="renderer-timers":
            objects.add("initialized_renderer_marker_flags_0_1_32_33")
            objects.add("bounded_renderer_timer_clothing_or_particle_free_branch")
        if kind=="renderer-cached-state":
            if op<4:objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op==0:objects.add("bounded_tree_and_selected_preallocated_frame_storage")
            if op==1:objects.add("finite_vector_length_and_four_initialized_frames")
            if op>=2:objects.add("existing_unique_key_two_node_hash_bucket_no_insertion")
        if kind=="scarf-cape":
            objects.add("valid_disjoint_preallocated_vector_capacity")
            if op in (0,2):objects.add("initialized_renderer_marker_flags_0_1_32_33_and_bounded_tree")
            if op==2:objects.add("blocked_pauldron_branch_only")
        if kind=="renderer-clock-dependencies":
            if op in (0,2):objects.add("initialized_renderer_marker_flags_0_1_32_33")
            if op in (0,1):objects.add("finite_non_sleeping_pre_emission_timer")
            if op==2:objects.add("bounded_initialized_shadow_tree")
            if op==3:objects.add("initialized_or_null_hood_child_unsigned_timers")
        if kind=="renderer-virtual":
            if op<5:objects.add("initialized_renderer_marker_flags_0_1_32_33")
            objects.add("bounded_inline_clothing_non_sleeping_no_particle_emission")
        if kind=="renderer-vectors-final":
            if op in (0,2,4):objects.add("valid_disjoint_preallocated_vector_capacity")
            if op in (0,1):objects.add("exact_predicate_denial_no_rng_or_particle_emission")
            if op==3:objects.add("initialized_nonnull_g_pApp_no_construction")
        if kind=="draconic-cached":
            objects.add("existing_unique_signed_key_two_node_bucket_no_insertion")
            if op==0:objects.add("same_tick_only_no_animation_transition")
        if kind=="tile-lifecycle":
            objects.add("empty_owned_pointers_field_cleanup" if op==0 else "initialized_extra_null_world_no_allocation")
        if kind=="renderer-guards":
            objects.add("bounded_signed_tree_missing_or_null_logic_no_dynamic_cast" if op==0 else "initialized_world_renderer_no_reset_inline_clothing")
        if kind=="renderer-math":
            objects.add("finite_scalar_import_argument_response_only")
            if op in (1,3):objects.add("initialized_renderer_marker_flags_0_1_32_33")
        if kind=="particle-follow":
            objects.add("fresh_capture_allocation_exact_stored_code_addresses_not_invoked")
        if kind=="particle-destruction":
            objects.add("ordered_nested_storage_release_no_terminal_virtual_disposal")
        if kind=="particle-ownership":
            objects.add("ordered_storage_release_no_terminal_pointee_destruction")
        if kind=="particle-lifecycle":
            objects.add(("initialized_existing_or_invalid_emitter_handle_no_creation","bounded_finite_emitter_timer_or_expiration_no_emission","bounded_32_slot_emitter_array_and_inactive_particle_arrays_no_virtual_dispatch")[op])
        if kind=="entity-list-reorder":
            objects.add("bounded_initialized_list_fresh_node_replacement_no_pointee_destruction" if op<4 else "bounded_initialized_list_remove_without_pointee_destruction")
        if kind=="world-list-removal":
            objects.add("bounded_initialized_circular_doubly_linked_list_ordered_free_no_post_release_access")
        if kind=="mechanical-dove":
            objects.add("successful_fresh_32_byte_allocation_optional_old_pointer_relinquishment")
        fp=(kind=="particle-emission") or (kind=="particle-active" and op==0) or (kind=="particle-v2-state" and op==3) or (kind=="particle-init" and op==1) or (kind=="particle-lifecycle" and op!=0) or (kind in ("renderer-math","mechanical-dove","mystical-update")) or (kind=="renderer-guards" and op==1) or (kind=="renderer-virtual" and op in (3,4)) or (kind=="renderer-clock-dependencies" and op in (0,1,2)) or (kind=="scarf-cape") or (kind=="short-fp") or (kind=="renderer-cached-state" and op in (1,3)) or (kind=="scrollbar-getters" and op==1) or (kind=="drones-captures") or (kind=="renderer-timers" and op in (0,1,2,3,4,6)) or (kind=="renderer-actions" and op in (0,3,4,5,6)) or (kind=="renderer-family" and op in (6,17)) or (kind=="renderer-wings" and op in (0,1,5,6,8,9)) or (kind in ("short-geometry","short-geometry-retry") and op in (0,1,2,3,4,5,7,9,10)) or (kind=="game-respawn" and op==4) or (kind=="game-mutations" and op==3) or (kind=="game-storage" and op in (1,2,3)) or (kind=="renderer-state" and op==1) or (kind=="game" and op==6) or (kind=="clock" and op in (4,5,8,9,12,13,15)) or (kind=="family" and 5<=op<=8)
        result[a]=dict(model=r["model"],native_cases=cases,game_state_local_closure=kind not in ("renderer-math","mechanical-dove","world-list-removal","entity-list-reorder","particle-follow","particle-ownership","particle-destruction","particle-constructor","particle-vector-copy","particle-settings-copy"),
                       conditional_global=uses_app or kind=="drones-captures",conditional_objects=sorted(objects),
                       game_state_immutable=uses_immutable,guarded_fp_semantic=fp,
                       fp_domain=("bounded finite inputs; binary64 intermediates; FPCR 0" if (kind in ("short-geometry","short-geometry-retry") and op in (2,3)) or (kind=="renderer-math" and op in (0,1)) else "bounded finite binary32 inputs; FPCR 0") if fp else "")
        if kind in ("renderer-math","mechanical-dove","world-list-removal","entity-list-reorder","particle-follow","particle-ownership","particle-destruction","particle-constructor"):
            assert callbacks
            result[a]["callbacks"]=sorted(callbacks)
            result[a]["conditional_external_math" if kind=="renderer-math" else "conditional_list_free" if kind=="world-list-removal" or (kind=="entity-list-reorder" and op==4) else "conditional_list_reorder" if kind=="entity-list-reorder" else "conditional_particle_ownership" if kind in ("particle-ownership","particle-destruction") else "conditional_allocator"]=True
        if kind in ("particle-vector-copy","particle-settings-copy"):
            assert callbacks
            result[a]["callbacks"]=sorted(callbacks)
            result[a]["conditional_allocator"]=(kind=="particle-vector-copy" or op==0)
            result[a]["conditional_memcpy"]=(kind=="particle-settings-copy")
    assert len(result)==count
    return result

def verify_emission_array(data,text,symbols,batch,names,base,machine_rows,existing):
    """Replay separate fixtures, extending the already counted emission root only."""
    stem="particle-emission-array"
    report=json.loads(pinned(batch/(stem+"-evidence.json"),"efa07fa3de84dc07d1bee0953e8422e86141b171574c217ca56dbf37474c9dd5"))
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==pea.CATALOG
    assert report["inspection_artifact"]==pea.INSPECTION and report["constructor_artifact"]==pea.CONSTRUCTOR
    assert report["coverage_credit"]==0 and not report["rejected"] and len(report["models"])==1
    assert report["native_cases"]==pea.CASES==160
    assert pinned(batch/"compiled-native-result.txt","28e30081afaf0ed269a0a659881350da5edc9e61a82a8450e966a7a1d3754888").decode().strip()=="5 emission domain extensions, 160 native/compiled comparisons, zero new root credit"
    lines=pinned(batch/(stem+"-fixtures.txt"),"c412238c336530fada4cc22606f70bcb1322f41640124b4d22e49e41035e8465").decode().splitlines()
    assert lines[0]=="gt403-particle-emission-array-v1" and len(lines)==161
    fixtures=[[int(x,16) for x in line.split()] for line in lines[1:]]
    r=report["models"][0];va=r["va"];a=va+base;size=r["size"];name,op=pea.ROOTS[va]
    assert va==0xf1f898 and a in existing and a not in machine_rows and names[a]==r["name"]
    assert existing[a]["model"].startswith("ParticleEmissionModel::") and existing[a]["native_cases"]==32
    assert r["native_cases"]==160 and r["model"]=="ParticleEmissionArrayModel::"+name
    image=mc.Image(data);assert not image.textrel
    binding=gs.global_binding(image);assert binding==report["global_binding"]
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
    raw=image.file_bytes(va,size)
    assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
    assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
    assert len(r["case_evidence"])==160
    for seed,e in enumerate(r["case_evidence"]):
        vals,actual=pea.fixture(image,va,raw,op,seed,binding)
        assert vals==fixtures[seed] and vals[:3]==[va,seed,pea.TYPES[seed//32]]
        assert json.loads(json.dumps(actual))==e,(hex(va),seed,"array emission evidence")
        assert e["trace"].count(pea.TARGETS[pea.TYPES[seed//32]])==e["switches"]==1+seed%3
        assert len(e["selected"])==e["switches"] and all(b["kind"]=="defined_plt" for b in e["bindings"])
    existing[a]["native_cases"]+=160
    existing[a]["conditional_objects"]=sorted(set(existing[a]["conditional_objects"])|{
        "five_additional_positive_count_emission_types_7_63_143_39_47",
        "initialized_constructor_backed_128_byte_owned_arrays_no_duplicate_root_credit"})
    return 160

# Separate evidence domains: existing roots are extended, never counted again.
import particle_math as pmat
import random_range_int as rri

PARTICLE_BATCHES={
    "random-range-int":(rri,"RandomRangeIntModel::",1,None,
        "6e32fd5835e5eb865fa903c930877ed8a7d4bc7b2f21b61905da4cbec2db4b14",
        "6b277d647e344bb3de590c5bfba70beddafd7c566069055e3dda94c3c94f498e",
        "603600975c13916761f58e2f3eb2e65a78571d79a07295e2ff95b1f9f79f9027",
        "1 independent random-range-int model, 32 conditional native/compiled comparisons"),
    "particle-math":(pmat,"ParticleMathModel::",2,None,
        "c450a268fb79d3174e2546b87e83cb43b4b81665de71afa4650e135603ec695f",
        "1fa482582d36063362f39f692096be2b46163a203f3dc39edfa286f5a99109f3",
        "d15dff4e88e930e1e5cd8e0883c2b1ef9842f3c5f03e80a3a963cdf908c84443",
        "2 independent particle-math models, 64 native/compiled comparisons"),
    "particle-emission-203":(pe203,"ParticleEmission203Model::",1,192,
        "336c675857f80c9fb9c710cfc5b109f2bcaca93772ab8b7d2ccfa4f659a94796",
        "3120575cb93f8bdd68d6dd0a27babef6a4f6d215e897c07f8dd66fe1dd4f3b7c",
        "7af8ae07887a1dd194126f2ddeec2403ee934b75a9ef60341607256b1fd069b3",
        "1 type 203 emission domain extension, 32 native/compiled comparisons, zero new root credit"),
    "particle-vector-growth":(pvg,"ParticleVectorGrowthModel::",2,32,
        "292f3feb839e7809a07601bec1c3ce09da36a998d9f7bbef5a758383e9f2442f",
        "4e13f333f10b5471669230adeeadc93d996590093e94e8a2997b340fb861d801",
        "77135b44562fe18ee4e17e2105c8cae3d270bd98501790394b64ee0dd2c36161",
        "2 vector growth domain extensions, 64 native/compiled comparisons, zero new root credit"),
    "particle-emitter-growth":(peg,"ParticleEmitterGrowthModel::",1,32,
        "d65b43467da2036ec07def758fa071dba6e852d826a54737af328203100557a4",
        "3e3dc79e188e357d01065eb141c311f1628f070520faf6512def52c4971f7fe2",
        "e8ea2ecf27a2777df5b0bab973631bf59372202191134edf40790cfadebadf7f",
        "1 emitter assignment growth domain extension, 32 native/compiled comparisons, zero new root credit"),
    "particle-random-shrink":(prs,"ParticleRandomShrinkModel::",2,None,
        "282f956a014e3e4ccd6af89f8f03b4f3f6669963be62a001bfe551b9224a1185",
        "93a908ba544e0beb6d3f12c101eef0552e2cd9fcbec0177546a96378fe3d8d1b",
        "dac1ce657d5ce20517b7191022f0ebce27f872d81375194790626d9dbf744a04",
        "2 independent particle-random-shrink models, 64 conditional native/compiled comparisons"),
}

def verify_particle_batch(data,text,symbols,batch,names,base,machine_rows,existing,kind):
    mod,prefix,count,prior_cases,eh,fh,ch,verdict=PARTICLE_BATCHES[kind]
    report=json.loads(pinned(batch/(kind+"-evidence.json"),eh))
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==mod.CATALOG
    assert report["inspection_artifact"]==mod.INSPECTION
    if prior_cases is not None:
        assert report["coverage_credit"]==0 and report["previous_artifact"]==mod.PREVIOUS
    if kind=="particle-emission-203":assert report["constructor_artifact"]==mod.CONSTRUCTOR
    if kind=="particle-emitter-growth":assert report["growth_artifact"]==mod.GROWTH_EVIDENCE
    assert not report["rejected"] and report["native_cases"]==count*mod.CASES==count*32
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count and set(evidence)==set(mod.ROOTS)
    assert pinned(batch/"compiled-native-result.txt",ch).decode().strip()==verdict
    lines=pinned(batch/(kind+"-fixtures.txt"),fh).decode().splitlines()
    assert lines[0]==f"gt403-{kind}-v1" and len(lines)==1+count*32
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert va in evidence and 0<=seed<32 and (va,seed) not in fixtures
        fixtures[va,seed]=vals
    image=mc.Image(data);assert not image.textrel
    binding=gs.global_binding(image);assert binding==report["global_binding"]
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    allowed={"particle-emission-203":set(),"particle-vector-growth":{"malloc","free"},
             "particle-emitter-growth":{"malloc","free","memcpy"},"particle-random-shrink":{"rand"},"particle-math":{"atan2f"},"random-range-int":{"rand"}}[kind]
    result={}
    for va,r in evidence.items():
        a=va+base;name,op=mod.ROOTS[va];size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==32
        assert r["model"]==prefix+name and {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        if prior_cases is None:assert a not in existing
        else:
            assert a in existing and existing[a]["native_cases"]==prior_cases
            expected_prefix={"particle-emission-203":"ParticleEmissionModel::",
                             "particle-vector-growth":"ParticleVectorModel::",
                             "particle-emitter-growth":"ParticleSettingsCopyModel::"}[kind]
            assert existing[a]["model"].startswith(expected_prefix)
        raw=image.file_bytes(va,size)
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        assert len(r["case_evidence"])==32
        objects=set();callbacks=set();uses_immutable=False;uses_app=False
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=mod.fixture(image,va,raw,op,seed,binding)
            assert vals==fixtures[va,seed] and e["seed"]==seed
            assert json.loads(json.dumps(actual))==e,(hex(va),seed,"particle batch replay")
            uses_immutable|=bool(e["immutable"])
            uses_app|=e["bias"]+gs.GOT in e["reads"]
            if e["tls"]:objects.add("synthetic_TPIDR_EL0_guard_0x28")
            imports={}
            for bind in e["bindings"]:
                if bind["kind"]=="defined_plt":objects.add("defined_PLT:"+bind["symbol"])
                else:
                    assert bind["kind"]=="import_plt" and bind["symbol"] in allowed
                    imports[bind["branch_va"]]=bind["symbol"]
                    callbacks.add("synthetic_import:"+bind["symbol"])
            events=e.get("math_import_events",e.get("rng_import_events",e.get("heap_import_events",[])))
            assert {ev["plt"]:ev["symbol"] for ev in events}==imports
            assert all(ev["site"] in e["trace"] and ev["plt"] in e["trace"] and ev["synthetic_return"] in e["trace"] for ev in events)
            if kind=="particle-emission-203":
                assert vals[2]==203 and e["switches"]==1+seed%3 and len(e["selected"])==e["switches"]
                assert e["trace"].count(0xf81318)==1
            elif kind=="particle-vector-growth":
                _,_,_,n,sz,cap,old,fresh,*_=vals
                assert 0<=n<=cap<sz<=4
                assert [ev["symbol"] for ev in events]==(["malloc","free"] if old else ["malloc"])
                assert events[0]["argument"]==16*sz and events[0]["response"]==fresh
                if old:assert events[1]["argument"]==old
            elif kind=="particle-emitter-growth":
                sizes=vals[5:7];caps=vals[7:9]
                assert any(s>c for s,c in zip(sizes,caps))
                assert events[0]["symbol"]=="memcpy" and events[0]["memory_size"]==85
                assert [ev["argument"] for ev in events if ev["symbol"]=="malloc"]==[16*s for s,c in zip(sizes,caps) if s>c]
            elif kind=="particle-math":
                if op==0:
                    assert not events and e["switch_proof"]["table_sha256"]=="8d6db318183108eadce69a087304d484952e1eb05cda439fe07a542d780939f9"
                    objects.add("exact_HSV_relative_switch_six_sectors_and_grayscale")
                else:
                    assert len(events)==1 and events[0]["symbol"]=="atan2f" and events[0]["site"]==0xa5640c and events[0]["width"]==32
                    assert events[0]["argument"]==e["result"][1:3]
                    objects.add("finite_two_point_differences_and_explicit_atan2f_return")
            elif kind=="random-range-int":
                assert va==0xa57440 and len(events)==int(vals[3]!=vals[4])==int(e["active"])
                assert all(ev["owner"]==va and ev["site"]==0xa57458 and ev["plt"]==0x970260 and ev["response"]==vals[5] for ev in events)
                assert not e["reads"] and not e["writes"] and not e["immutable"] and not e["tls"] and e["fpsr"]==0
                objects.add("signed_int32_representable_difference_and_sum_equal_bounds_skip_rand")
            else:
                assert len(events)==int(e["active"]) and (op!=0 or e["active"])
                assert all(ev["owner"]==0xa57478 and ev["site"]==0xa5748c and ev["plt"]==0x970260 and 0<=ev["response"]<=0x7fffffff for ev in events)
        if prior_cases is not None:
            old=existing[a];old["native_cases"]+=32
            if kind=="particle-emission-203":
                objects.update(("positive_count_emission_type_203_first_and_subsequent","initialized_constructor_backed_128_byte_owned_arrays_no_duplicate_root_credit"))
            else:
                objects.update(("bounded_disjoint_vector_growth","ordered_nonterminal_retain_release_and_optional_old_storage_free"))
                old["callbacks"]=sorted(set(old.get("callbacks",[]))|callbacks)
                old["conditional_allocator"]=True;old["conditional_growth"]=True
                old["game_state_local_closure"]=False
            old["conditional_objects"]=sorted(set(old["conditional_objects"])|objects)
        else:
            if kind in ("particle-random-shrink","random-range-int"):objects.add("explicit_rand_response_no_rng_state")
            result[a]=dict(model=r["model"],native_cases=32,game_state_local_closure=False,
                conditional_global=uses_app,conditional_objects=sorted(objects),game_state_immutable=uses_immutable,
                guarded_fp_semantic=kind!="random-range-int",fp_domain=("" if kind=="random-range-int" else "bounded finite binary32 inputs; FPCR 0; explicit synthetic rand response" if kind=="particle-random-shrink" else "bounded finite binary32 inputs; FPCR 0; original HSV or explicit synthetic atan2f response"),
                callbacks=sorted(callbacks),conditional_rng=kind in ("particle-random-shrink","random-range-int"),conditional_external_math=kind=="particle-math" and op==1)
    return result
