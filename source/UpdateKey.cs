namespace DecoyGuard {
// Public half of the release signing key. "Sign Release.ps1" fills this in.
// While it is empty, DecoyGuard never installs an update by itself: it only opens the release page.
public static class UpdateKey {
    public const string PublicXml = "";
}
}
