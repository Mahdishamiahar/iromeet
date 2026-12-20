/**
 * afterPack hook for electron-builder (Linux/macOS host).
 * Replaces the icon and version resources of the Windows exe using the
 * pure-JS resedit library (no wine required).
 */
const fs = require('fs');
const path = require('path');

module.exports = async function afterPack(context) {
  if (context.electronPlatformName !== 'win32') return;

  const { NtExecutable, NtExecutableResource, Data, Resource } = require('resedit');

  const exePath = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.exe`);
  const iconPath = path.join(__dirname, 'build', 'icon.ico');

  const exe = NtExecutable.from(fs.readFileSync(exePath));
  const res = NtExecutableResource.from(exe);

  // ---- Replace icons -------------------------------------------------------
  const iconFile = Data.IconFile.from(fs.readFileSync(iconPath));
  const groups = Resource.IconGroupEntry.fromEntries(res.entries).map((e) => e.id);
  for (const groupId of groups) {
    Resource.IconGroupEntry.replaceIconsForResource(
      res.entries,
      groupId,
      1033,
      iconFile.icons.map((item) => item.data)
    );
  }

  // ---- Replace version info ------------------------------------------------
  const pkg = require(path.join(__dirname, 'package.json'));
  const [a, b, c] = pkg.version.split('.').map((n) => parseInt(n, 10) || 0);
  const viList = Resource.VersionInfo.fromEntries(res.entries);
  if (viList.length > 0) {
    const vi = viList[0];
    vi.setFileVersion(a, b, c, 0, 1033);
    vi.setProductVersion(a, b, c, 0, 1033);
    vi.setStringValues(
      { lang: 1033, codepage: 1200 },
      {
        FileDescription: 'IroMeet — Irovan Meet Desktop',
        ProductName: 'IroMeet',
        CompanyName: 'Irovan',
        LegalCopyright: 'Copyright © 2026 Irovan',
        OriginalFilename: `${context.packager.appInfo.productFilename}.exe`
      }
    );
    vi.outputToResourceEntries(res.entries);
  }

  res.outputResource(exe);
  fs.writeFileSync(exePath, Buffer.from(exe.generate()));
  console.log(`  • patched exe resources (icon + version) via resedit: ${exePath}`);
};
