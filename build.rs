fn main() {
    println!("cargo:rerun-if-changed=res/icons/AUTO-MAS.ico");
    println!("cargo:rerun-if-changed=LICENSE");
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-env-changed=AUTO_MAS_UPDATER_VERSION");
    let version = std::env::var("AUTO_MAS_UPDATER_VERSION").unwrap_or_else(|_| "v0.1.1".into());
    println!("cargo:rustc-env=AUTO_MAS_UPDATER_VERSION={version}");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductVersion", version.trim_start_matches('v'));
        res.set("FileVersion", version.trim_start_matches('v'));
        let parts: Vec<u16> = version
            .trim_start_matches('v')
            .split('.')
            .map(|s| s.parse().expect("updater version vX.Y.Z"))
            .collect();
        assert_eq!(parts.len(), 3);
        let numeric =
            ((parts[0] as u64) << 48) | ((parts[1] as u64) << 32) | ((parts[2] as u64) << 16);
        res.set_version_info(winresource::VersionInfo::PRODUCTVERSION, numeric);
        res.set_version_info(winresource::VersionInfo::FILEVERSION, numeric);
        res.set_icon("res/icons/AUTO-MAS.ico");
        res.set("ProductName", "AUTO-MAS Setup");
        res.set("FileDescription", "AUTO-MAS Installer");
        res.set("CompanyName", "AUTO-MAS Team");
        res.set_manifest(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="AUTO-MAS.Setup" type="win32"/>
  <description>AUTO-MAS Setup</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#,
        );
        if let Err(err) = res.compile() {
            panic!("failed to compile Windows resource manifest/icon: {err}");
        }
    }
}
