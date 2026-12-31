-- SQLite JSON1, using Bungie's unmodified main database. All derived objects
-- belong to one connection. Use this script once per manifest generation.
SAVEPOINT build_banshee;
CREATE TEMP TABLE banshee_weapon AS
SELECT i.id & 4294967295 AS weapon_hash,
       json_extract(i.json,'$.displayProperties.name') AS weapon_name,
       json_extract(i.json,'$.stats.statGroupHash') AS stat_group_hash,
       json_extract(i.json,'$.itemTypeDisplayName') AS weapon_type,
       json_extract(i.json,'$.itemSubType') AS subtype,
       json_extract(i.json,'$.inventory.tierTypeName') AS tier,
       json_extract(i.json,'$.equippingBlock.ammoType') AS ammo_type,
       json_extract(i.json,'$.inventory.bucketTypeHash') AS bucket_hash,
       json_extract(i.json,'$.defaultDamageTypeHash') AS damage_hash,
       json_extract(d.json,'$.displayProperties.name') AS damage,
       json_extract(i.json,'$.equippable') AS equippable,
       json_extract(i.json,'$.redacted') AS redacted
FROM main.DestinyInventoryItemDefinition i
LEFT JOIN main.DestinyDamageTypeDefinition d
 ON d.id=((json_extract(i.json,'$.defaultDamageTypeHash')+2147483648)&4294967295)-2147483648
WHERE json_extract(i.json,'$.itemType')=3;
CREATE UNIQUE INDEX temp.bw_id ON banshee_weapon(weapon_hash);
CREATE INDEX temp.bw_name ON banshee_weapon(weapon_name COLLATE NOCASE,weapon_hash);

CREATE TEMP TABLE banshee_armor AS
SELECT id & 4294967295 AS armor_hash,
       json_extract(json,'$.displayProperties.name') AS armor_name,
       json_extract(json,'$.itemTypeDisplayName') AS slot_name,
       json_extract(json,'$.inventory.bucketTypeHash') AS bucket_hash,
       json_extract(json,'$.inventory.tierTypeName') AS tier,
       json_extract(json,'$.classType') AS class_type,
       CASE json_extract(json,'$.classType') WHEN 0 THEN 'Titan' WHEN 1 THEN 'Hunter'
            WHEN 2 THEN 'Warlock' WHEN 3 THEN 'Any' END AS class_name,
       json_extract(json,'$.equippable') AS equippable,
       json_extract(json,'$.redacted') AS redacted
FROM main.DestinyInventoryItemDefinition WHERE json_extract(json,'$.itemType')=2;
CREATE UNIQUE INDEX temp.ba_id ON banshee_armor(armor_hash);
CREATE INDEX temp.ba_name ON banshee_armor(armor_name COLLATE NOCASE,armor_hash);

CREATE TEMP VIEW banshee_equipment AS
SELECT weapon_hash AS item_hash FROM banshee_weapon
UNION ALL SELECT armor_hash FROM banshee_armor;

CREATE TEMP TABLE banshee_membership AS
SELECT m.value AS armor_hash,d.id & 4294967295 AS set_hash,
       json_extract(d.json,'$.displayProperties.name') AS set_name
FROM main.DestinyEquipableItemSetDefinition d, json_each(d.json,'$.setItems') m;
CREATE INDEX temp.bm_id ON banshee_membership(armor_hash,set_hash);

CREATE TEMP TABLE banshee_bonus AS
SELECT d.id & 4294967295 AS set_hash,json_extract(b.value,'$.requiredSetCount') AS pieces,
       json_extract(b.value,'$.sandboxPerkHash') AS perk_hash,
       json_extract(p.json,'$.displayProperties.name') AS perk_name,
       json_extract(p.json,'$.displayProperties.description') AS description
FROM main.DestinyEquipableItemSetDefinition d JOIN json_each(d.json,'$.setPerks') b
LEFT JOIN main.DestinySandboxPerkDefinition p
 ON p.id=((json_extract(b.value,'$.sandboxPerkHash')+2147483648)&4294967295)-2147483648;

CREATE TEMP TABLE banshee_plug AS
SELECT id & 4294967295 AS plug_hash,
       json_extract(json,'$.displayProperties.name') AS plug_name,
       json_extract(json,'$.itemTypeDisplayName') AS plug_kind,
       json_extract(json,'$.plug.plugCategoryHash') AS category_hash,
       json_extract(json,'$.plug.plugCategoryIdentifier') AS identifier,
       json_extract(json,'$.plug.isDummyPlug') AS dummy,
       json_extract(json,'$.displayProperties.description') AS plug_description,
       json_extract(json,'$.plug.insertionMaterialRequirementHash') AS insertion_cost,
       json_extract(json,'$.plug.energyCost.energyCost') AS energy_cost,
       json_extract(json,'$.plug.energyCost.energyTypeHash') AS energy_type_hash,
       json_extract(json,'$.plug.insertionRules') AS insertion_rules,
       json_extract(json,'$.plug.enabledRules') AS enabled_rules
FROM main.DestinyInventoryItemDefinition WHERE json_type(json,'$.plug')='object';
CREATE UNIQUE INDEX temp.bp_id ON banshee_plug(plug_hash);
CREATE INDEX temp.bp_name ON banshee_plug(plug_name COLLATE NOCASE);

-- Keep duplicate investments and condition flags. Item and plug hashes share
-- the inventory item namespace. Do not multiply investments by source rows.
CREATE TEMP TABLE banshee_investment AS
SELECT i.id & 4294967295 AS item_hash, j.key AS position,
       json_extract(j.value,'$.statTypeHash') AS stat_hash,
       json_extract(j.value,'$.value') AS value,
       json_extract(j.value,'$.isConditionallyActive') AS conditional
FROM main.DestinyInventoryItemDefinition i JOIN json_each(i.json,'$.investmentStats') j
WHERE (i.id & 4294967295) IN (SELECT item_hash FROM banshee_equipment UNION SELECT plug_hash FROM banshee_plug);
CREATE INDEX temp.binv ON banshee_investment(item_hash,position);

CREATE TEMP TABLE banshee_display AS
SELECT w.weapon_hash, json_extract(j.value,'$.statHash') AS stat_hash,
       json_extract(j.value,'$.value') AS display_value
FROM banshee_weapon w JOIN main.DestinyInventoryItemDefinition i
 ON i.id=((w.weapon_hash+2147483648)&4294967295)-2147483648
JOIN json_each(i.json,'$.stats.stats') j;
CREATE UNIQUE INDEX temp.bdisplay ON banshee_display(weapon_hash,stat_hash);

CREATE TEMP TABLE banshee_curve AS
SELECT d.id & 4294967295 AS group_hash, json_extract(s.value,'$.statHash') AS stat_hash,
       json_extract(p.value,'$.value') AS raw, json_extract(p.value,'$.weight') AS display
FROM main.DestinyStatGroupDefinition d JOIN json_each(d.json,'$.scaledStats') s
JOIN json_each(s.value,'$.displayInterpolation') p;
CREATE UNIQUE INDEX temp.bcurve ON banshee_curve(group_hash,stat_hash,raw);

-- The named trait plug and its sandbox effect(s) have different identities.
-- Keep every effect, including unresolved hashes and non-visible effects.
CREATE TEMP TABLE banshee_item_perk AS
SELECT i.id & 4294967295 AS item_hash, p.key AS perk_index,
       json_extract(p.value,'$.perkHash') AS perk_hash,
       json_extract(p.value,'$.perkVisibility') AS visibility,
       json_extract(d.json,'$.displayProperties.name') AS perk_name,
       json_extract(d.json,'$.displayProperties.description') AS description,
       d.id IS NOT NULL AS resolved
FROM main.DestinyInventoryItemDefinition i
JOIN json_each(i.json,'$.perks') p
LEFT JOIN main.DestinySandboxPerkDefinition d
 ON d.id=((json_extract(p.value,'$.perkHash')+2147483648)&4294967295)-2147483648
WHERE (i.id & 4294967295) IN (SELECT item_hash FROM banshee_equipment)
   OR (i.id & 4294967295) IN (SELECT plug_hash FROM banshee_plug);
CREATE UNIQUE INDEX temp.bip_id ON banshee_item_perk(item_hash,perk_index);
CREATE INDEX temp.bip_perk ON banshee_item_perk(perk_hash,item_hash);

CREATE TEMP TABLE banshee_whitelist AS
SELECT t.id & 4294967295 AS type_hash, json_extract(w.value,'$.categoryHash') AS category_hash,
       json_extract(w.value,'$.categoryIdentifier') AS identifier
FROM main.DestinySocketTypeDefinition t, json_each(t.json,'$.plugWhitelist') w;
CREATE INDEX temp.bwl_id ON banshee_whitelist(type_hash,category_hash,identifier);

CREATE TEMP TABLE bw_entries AS
SELECT w.item_hash, 'entry' AS block, s.key AS slot, s.value AS doc
FROM banshee_equipment w JOIN main.DestinyInventoryItemDefinition i
 ON i.id=((w.item_hash+2147483648)&4294967295)-2147483648
JOIN json_each(i.json,'$.sockets.socketEntries') s
UNION ALL
SELECT w.item_hash, 'intrinsic', s.key, s.value
FROM banshee_equipment w JOIN main.DestinyInventoryItemDefinition i
 ON i.id=((w.item_hash+2147483648)&4294967295)-2147483648
JOIN json_each(i.json,'$.sockets.intrinsicSockets') s;

CREATE TEMP TABLE banshee_socket AS
SELECT item_hash,block,slot,json_extract(doc,'$.socketTypeHash') AS type_hash,
       coalesce(json_extract(doc,'$.singleInitialItemHash'),json_extract(doc,'$.plugItemHash')) AS initial_hash,
       json_extract(doc,'$.randomizedPlugSetHash') AS random_set,
       json_extract(doc,'$.reusablePlugSetHash') AS reusable_set,
       json_extract(doc,'$.defaultVisible') AS visible,
       json_extract(doc,'$.plugSources') AS plug_sources
FROM bw_entries;
CREATE UNIQUE INDEX temp.bs_id ON banshee_socket(item_hash,block,slot);
CREATE INDEX temp.bs_random ON banshee_socket(random_set);
CREATE INDEX temp.bs_reusable ON banshee_socket(reusable_set);

CREATE TEMP TABLE banshee_socket_category AS
SELECT w.item_hash, 'entry' AS block, j.value AS slot,
       json_extract(c.value,'$.socketCategoryHash') AS socket_category_hash,
       json_extract(d.json,'$.displayProperties.name') AS socket_category
FROM banshee_equipment w JOIN main.DestinyInventoryItemDefinition i
 ON i.id=((w.item_hash+2147483648)&4294967295)-2147483648
JOIN json_each(i.json,'$.sockets.socketCategories') c JOIN json_each(c.value,'$.socketIndexes') j
LEFT JOIN main.DestinySocketCategoryDefinition d
 ON d.id=((json_extract(c.value,'$.socketCategoryHash')+2147483648)&4294967295)-2147483648;
CREATE INDEX temp.bsc_id ON banshee_socket_category(item_hash,block,slot);

CREATE TEMP TABLE banshee_inline AS
SELECT item_hash,block,slot,j.key AS position,json_extract(j.value,'$.plugItemHash') AS plug_hash
FROM bw_entries, json_each(doc,'$.reusablePlugItems') j;
CREATE INDEX temp.bi_id ON banshee_inline(item_hash,block,slot);
DROP TABLE temp.bw_entries;

-- Include recipe-only sets as evidence of intrinsic families. Only sockets
-- linked to this specific weapon can produce theoretical options below.
CREATE TEMP TABLE banshee_pool AS
SELECT i.id & 4294967295 AS set_hash,j.key AS position,
       json_extract(j.value,'$.plugItemHash') AS plug_hash,
       json_extract(j.value,'$.craftingRequirements') AS crafting,
       json_extract(j.value,'$.currentlyCanRoll') AS can_roll
FROM main.DestinyPlugSetDefinition i, json_each(i.json,'$.reusablePlugItems') j;
CREATE UNIQUE INDEX temp.bpool_id ON banshee_pool(set_hash,position);
CREATE INDEX temp.bpool_reverse ON banshee_pool(plug_hash,set_hash);

CREATE TEMP VIEW banshee_source AS
SELECT item_hash,block,slot,type_hash,initial_hash AS plug_hash,
       CASE block WHEN 'intrinsic' THEN 'intrinsic' ELSE 'initial' END AS source,
       NULL AS set_hash, NULL AS position,NULL AS can_roll
FROM banshee_socket WHERE initial_hash>0
UNION ALL
SELECT item_hash,block,slot,type_hash,plug_hash,'inline',NULL,position,NULL
FROM banshee_inline JOIN banshee_socket USING(item_hash,block,slot) WHERE plug_hash>0
UNION ALL
SELECT item_hash,block,slot,type_hash,plug_hash,'random',set_hash,position,can_roll
FROM banshee_socket JOIN banshee_pool ON set_hash=random_set WHERE plug_hash>0 AND set_hash>0
UNION ALL
SELECT item_hash,block,slot,type_hash,plug_hash,'reusable',set_hash,position,can_roll
FROM banshee_socket JOIN banshee_pool ON set_hash=reusable_set WHERE plug_hash>0 AND set_hash>0;

-- Recipe sockets belong to the recipe, not the resulting equipment definition.
CREATE TEMP TABLE banshee_recipe AS
SELECT json_extract(i.json,'$.crafting.outputItemHash') AS item_hash,
       i.id & 4294967295 AS recipe_hash, j.key AS slot,
       json_extract(j.value,'$.reusablePlugSetHash') AS set_hash
FROM main.DestinyInventoryItemDefinition i
JOIN json_each(i.json,'$.sockets.socketEntries') j
WHERE json_extract(i.json,'$.itemType')=30;
CREATE INDEX temp.br_output ON banshee_recipe(item_hash,slot);

CREATE TEMP VIEW banshee_cost AS
SELECT DISTINCT s.item_hash,'insertion' AS operation,NULL AS recipe_hash,
       s.slot,s.plug_hash,p.plug_name,p.insertion_cost AS requirement_hash,NULL AS crafting
FROM banshee_source s JOIN banshee_plug p USING(plug_hash)
WHERE s.block='entry' AND p.insertion_cost>0 AND (s.source!='random' OR s.can_roll=1)
UNION ALL
SELECT DISTINCT r.item_hash,'crafting',r.recipe_hash,r.slot,b.plug_hash,p.plug_name,
       h.value,b.crafting
FROM banshee_recipe r JOIN banshee_pool b USING(set_hash)
JOIN json_each(b.crafting,'$.materialRequirementHashes') h
LEFT JOIN banshee_plug p USING(plug_hash)
WHERE h.value>0;

-- Keep copied catalog views self-contained without copying raw definitions.
CREATE TEMP TABLE bw_redacted AS
SELECT id & 4294967295 AS item_hash FROM main.DestinyInventoryItemDefinition
WHERE json_extract(json,'$.redacted');
CREATE UNIQUE INDEX temp.bredacted ON bw_redacted(item_hash);

CREATE TEMP VIEW banshee_option AS
SELECT s.*,p.plug_name,p.plug_kind,p.category_hash,p.identifier,p.dummy,
 p.plug_description,p.energy_cost,p.energy_type_hash,p.insertion_rules,p.enabled_rules,
 CASE WHEN p.plug_hash IS NULL THEN
      CASE WHEN i.item_hash IS NOT NULL THEN 'redacted' ELSE 'missing_plug' END
      WHEN EXISTS(SELECT 1 FROM banshee_whitelist a WHERE a.type_hash=s.type_hash
                  AND a.category_hash=p.category_hash AND a.identifier=p.identifier) THEN 'listed'
      WHEN s.source='intrinsic' AND p.identifier='dummy_infuse' THEN 'infusion_placeholder'
      WHEN NOT EXISTS(SELECT 1 FROM banshee_whitelist a WHERE a.type_hash=s.type_hash) THEN 'no_whitelist'
      ELSE 'unlisted' END AS category_check
FROM banshee_source s LEFT JOIN banshee_plug p USING(plug_hash)
LEFT JOIN bw_redacted i ON p.plug_hash IS NULL AND i.item_hash=s.plug_hash;

-- Only index explicitly rollable, compatible random options. A catalog candidate
-- is independent of drop availability, unlocks or ownership.
CREATE TEMP TABLE banshee_roll AS
SELECT DISTINCT item_hash AS weapon_hash,slot,plug_hash,plug_name FROM banshee_option
WHERE item_hash IN (SELECT weapon_hash FROM banshee_weapon) AND source='random' AND block='entry' AND can_roll=1 AND category_check='listed'
 AND coalesce(dummy,0)=0;
CREATE INDEX temp.br_name ON banshee_roll(plug_name COLLATE NOCASE,weapon_hash,slot);
CREATE INDEX temp.br_weapon ON banshee_roll(weapon_hash,slot,plug_hash);
RELEASE build_banshee;
