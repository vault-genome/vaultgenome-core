// osascript -l JavaScript panel.js PID WAY PICTURE: a person who gives the file of a save panel's another name, in one
// way or another, and takes it; what the panel's field said before and after, and a picture of it before it is taken.
function run([pid, way, picture]) {
	ObjC.import("CoreGraphics")
	const shown = () => ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, 0)))
		.filter(w => w.kCGWindowOwnerPID == pid).length
	const person = Application("System Events"), shell = Application.currentApplication()
	shell.includeStandardAdditions = true
	const field = () => {
		try { return person.processes.whose({unixId: Number(pid)})[0].windows[0].sheets[0].textFields[0].value() } catch (e) { return `(not read: ${e.message})` }
	}
	const left = 123, right = 124, back = 51, times = (n, code) => { for (let i = 0; i < n; i++) person.keyCode(code) }
	const first = () => person.keyCode(left, {using: "command down"})
	const ways = {
		"before the name": () => { first(); person.keystroke("2") },
		"before the name, and the rest cut": () => { first(); person.keystroke("2"); times(4, right); person.keystroke("k", {using: "control down"}) },
		"over what is marked": () => person.keystroke("2"),
		"over all of it": () => { person.keystroke("a", {using: "command down"}); person.keystroke("2") },
		"the end taken back": () => { person.keyCode(right, {using: "command down"}); times(7, back) },
	}
	while (shown() < 2) delay(0.5)
	delay(2)
	const before = field()
	ways[way]()
	delay(1)
	const after = field()
	shell.doShellScript(`screencapture -x -t jpg '${picture}'`)
	for (let i = 0; i < 10 && shown() > 1; i++) { person.keystroke("\r"); delay(1) }
	return `${before} -> ${after}`
}
