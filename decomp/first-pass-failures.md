# First-pass failure inventory
Source: run 48128970485, artifact 16199244962, verified archive digest in STATUS.md. Addresses below are Ghidra virtual addresses (subtract 0x100000 for ELF VA). Body byte counts are Ghidra function-body address counts, not necessarily contiguous symbol sizes.

| Ghidra address | Function | Body bytes | Failure |
|---|---|---:|---|
| 00c19cb0 | DPadComponent::ProcessLastJoystickReading | 1744 | Type-size conflict |
| 00c1a474 | DPadComponent::ClearKeyInput | 212 | Type-size conflict |
| 00c9d044 | Particle::Render | 908 | Timeout |
| 00e70778 | WorldRenderer::DrawTile | 35284 | Timeout |
| 00ef7750 | AvatarRenderData::AddClothingParticles | 33868 | Type-size conflict |
| 00f063c4 | AvatarRenderData::UpdateSuperstarShades | 552 | Type-size conflict |
| 00f08f98 | AvatarRenderData::OnPunchStart | 11792 | Timeout |
| 00f5ae78 | Background_Growch::Update | 468 | Type-size conflict |
| 010d12b8 | AvatarRenderObjectCache::AvatarRenderObjectCache | 84336 | Timeout |
| 0111d628 | RidingWorldLockRenderObject::AddClothingParticles | 380 | Type-size conflict |
| 0112227c | FUN_0112227c | 380 | Type-size conflict |
| 011262f4 | HeartLocketRenderObject::AddClothingParticles | 292 | Type-size conflict |
| 0112d758 | SlitheringSlippersRenderObject::AddClothingParticles | 536 | Type-size conflict |
| 0112e794 | MexicanPointyBootsRenderObject::AddClothingParticles | 392 | Type-size conflict |
| 0113dbc4 | DeathAngelWingsRenderObject::AddClothingParticles | 924 | Type-size conflict |
| 0113fc80 | ScorpionLordStaffRenderObject::AddClothingParticles | 724 | Type-size conflict |
| 01148758 | TorchOfEnlightenmentRenderObject::RenderFrontArm | 952 | Type-size conflict |
| 011496f0 | TurkeySuckerRenderObject::RenderFrontArm | 380 | Type-size conflict |
| 011b50c4 | Background_DigitalRain::Update | 448 | Type-size conflict |
| 011c8eac | AnzuManager::GetChannelWithID | 2412 | Type-size conflict |
| 011ecb4c | PVE_Boss::RenderBackLayer | 896 | Type-size conflict |
| 012095d0 | BlingWingRenderObject::AddClothingParticles | 920 | Type-size conflict |
| 01250304 | OuroborosCharmRenderObject::RenderAura | 2160 | Type-size conflict |
| 01831e18 | FUN_01831e18 | 6064 | Varnode hash |

19 low-level "Overriding symbol with different type size"; 4 process timeouts; 1 recoverable "Unable to find unique hash for varnode". These are observed errors, not diagnosed root causes. A second pass is required; do not mark any resolved without actual pseudocode output.
