use extrablock::dns_cache::DnsCache;
use extrablock::fetch::check_sources_reachability;
use extrablock::top_domains::{
    build_combined_top_extracted, build_needed_names, combined_top_extracted_spec,
    load_top_domains, read_top_extracted,
};
use extrablock::{combine_blocklists, CombineOptions};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn end_to_end_plus_lite_tif_pipeline() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    fs::write(
        root.join("plus.txt"),
        "||ads.example.com^\n||sub.ads.example.com^\n0.0.0.0 tracker.example.org\n@@||allowed.example.net^\n||allowed.example.net^\n||googlevideo.com/generate_204\n||gstatic.com/gen_204?\n",
    )
    .unwrap();
    fs::write(
        root.join("lite.txt"),
        "||ads.example.com^\n||liteonly.example.io^\n",
    )
    .unwrap();
    fs::write(
        root.join("tif.txt"),
        "ads.example.com\nmalware.example.bad\n",
    )
    .unwrap();

    let config_json = serde_json::json!({
        "blocklists": [
            {"name": "PlusLocal", "url": "plus.txt"}
        ],
        "lite_blocklists": [
            {"name": "LiteLocal", "url": "lite.txt", "skip_top_check": true}
        ],
        "tif_blocklists": [
            {"name": "TifLocal", "url": "tif.txt", "skip_dns_check": false}
        ],
        "check_dns": false,
        "collapse_subdomains": true,
        "include_header": true,
        "output_dir": "out"
    });
    let cfg_path = root.join("config.json");
    fs::write(&cfg_path, serde_json::to_string_pretty(&config_json).unwrap()).unwrap();

    let opts = CombineOptions {
        no_dns: true,
        ..Default::default()
    };
    combine_blocklists(&cfg_path, &opts, None).unwrap();

    let plus_domains = fs::read_to_string(root.join("out/ExtraBlock_Plus_Domain.txt")).unwrap();
    assert!(plus_domains.contains("ads.example.com"));
    assert!(!plus_domains.contains("sub.ads.example.com")); // collapsed
    assert!(plus_domains.contains("tracker.example.org"));
    assert!(!plus_domains.contains("allowed.example.net")); // exception applied

    assert!(!plus_domains.contains("googlevideo.com"));
    assert!(!plus_domains.contains("gstatic.com"));

    let plus_adblock = fs::read_to_string(root.join("out/ExtraBlock_Plus_Adblock.txt")).unwrap();
    assert!(plus_adblock.contains("@@||allowed.example.net^"));
    assert!(plus_adblock.contains("||googlevideo.com/generate_204"));
    assert!(plus_adblock.contains("||gstatic.com/gen_204?"));

    let lite_domains = fs::read_to_string(root.join("out/ExtraBlock_Lite_Domain.txt")).unwrap();
    assert!(lite_domains.contains("liteonly.example.io"));

    let tif_domains = fs::read_to_string(root.join("out/ExtraBlock_TIF_Domain.txt")).unwrap();
    assert!(tif_domains.contains("malware.example.bad"));
    // TIF is standalone and keeps its own domains even if they are also in Plus
    assert!(tif_domains.contains("ads.example.com"));
}

#[test]
fn unified_seven_source_top_list_cache() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    let mut source_paths: Vec<PathBuf> = Vec::new();
    for i in 1..=7 {
        let p = root.join(format!("top_{i}.csv"));
        fs::write(&p, format!("1,popular{i}.example.com\n2,common.example.org\n")).unwrap();
        source_paths.push(p);
    }

    let needed = build_needed_names([
        "cdn.popular1.example.com",
        "api.popular7.example.com",
        "common.example.org",
    ]);

    let mut resolved = Vec::new();
    for sp in &source_paths {
        let (_found, res_path) = load_top_domains(
            sp.to_str().unwrap(),
            root,
            10,
            Some(root),
            24.0,
            Some(&needed),
            true,
        )
        .unwrap();
        resolved.push(res_path);
    }

    let (combined_path, combined_hdr) = combined_top_extracted_spec(root, &resolved).unwrap();
    assert!(build_combined_top_extracted(
        root,
        &resolved,
        &combined_path,
        &combined_hdr
    ));

    let hit = read_top_extracted(&combined_path, &combined_hdr, &needed).unwrap();
    assert!(hit.contains("popular1.example.com"));
    assert!(hit.contains("popular7.example.com"));
    assert!(hit.contains("common.example.org"));
}

#[test]
fn dns_cache_wal_recovery_and_compaction() {
    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("dns_cache.json");

    {
        let cache = DnsCache::new(Some(cache_path.clone()), 7.0, 0.0, 2.0);
        cache.mark_alive(["live.example.com".to_string()]);
        cache.mark_dead(["dead.example.com".to_string()]);
        cache.save(true).unwrap();
    }

    let reopened = DnsCache::new(Some(cache_path), 7.0, 30.0, 2.0);
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened.dead_count(), 1);
}

#[test]
fn check_sources_prunes_missing_local_source() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::write(root.join("good.txt"), "example.com\n").unwrap();

    let cfg_path = root.join("config.json");
    let cfg = serde_json::json!({
        "blocklists": [
            {"name": "Good", "url": "good.txt"},
            {"name": "Missing", "url": "missing.txt"}
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let (alive, dead) = check_sources_reachability(&cfg_path, true).unwrap();
    assert_eq!(alive, 1);
    assert_eq!(dead, 1);

    let updated: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(updated["blocklists"].as_array().unwrap().len(), 1);
}
