// windows.js PID: the windows of that process that are on the screen, as the window server knows them. Of the branch
// trial/console-applications alone.
function run([pid]) {
  ObjC.import("CoreGraphics");
  return ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, 0)))
    .filter(w => w.kCGWindowOwnerPID == pid)
    .map(w => w.kCGWindowBounds.Width + "x" + w.kCGWindowBounds.Height + " at " + w.kCGWindowLayer).join(", ") || "no window";
}
