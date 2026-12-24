// The setup wizard's steps: what Linux Hello is, the PIN, a finger, the face, and what comes next (UX8;
// #745). Part of the setup wizard (C4 component wizard).
//
// `settings` is the AgentSettings object of the Agent Link plugin, or any object with the same properties
// and calls (the tests use a plain QtObject). A PIN goes to the Agent only through it, over the PIN socket
// (ADR-0021), and no field keeps one: the next step asks again. The wizard starts no program.
import QtQuick
import QtQuick.Controls.Basic
import "pin.js" as Pin
import "fingers.js" as Fingers
import "face.js" as Face
import "setup.js" as Steps

Rectangle {
    id: setup
    required property var settings
    required property bool reachable
    signal finished()

    property string step: "welcome"
    readonly property var hasPin: Pin.isSet(settings.pinJson)
    readonly property var fingers: Fingers.enrolled(settings.fingersJson)
    readonly property var face: Face.hasFace(settings.faceJson)
    readonly property bool busy: settings.pinResult === "running" || Fingers.busy(settings.fingerResult) || Face.busy(settings.faceResult)
    readonly property bool mayGoOn: Steps.mayGoOn(step, hasPin, busy)

    readonly property string heading: ({
        welcome: "Set up Linux Hello", pin: "Your PIN", finger: "Your fingerprint", face: "Your face", done: "That is all"
    })[step]

    color: "#1d2433"

    function goOn() {
        if (step === "done") { finished(); return; }
        if (mayGoOn) step = Steps.after(step, Steps.steps(fingers, face));
    }
    Component.onCompleted: next.forceActiveFocus()
    onStepChanged: {
        if (step === "pin") newPin.forceActiveFocus();
        else if (step === "finger") fingerPin.forceActiveFocus();
        else if (step === "face") facePin.forceActiveFocus();
        else next.forceActiveFocus();
    }

    // The PIN step.
    readonly property string pinProblem: newPin.text === "" || again.text === "" ? "" : Pin.problem(newPin.text, again.text, settings.rulesJson)
    function savePin() {
        if (busy || newPin.text === "" || again.text === "" || pinProblem !== "") return;
        settings.setPin(newPin.text);
        newPin.text = ""; again.text = "";
    }
    onHasPinChanged: if (hasPin && step === "pin") next.forceActiveFocus()

    function recordFinger() {
        if (busy || fingerPin.text === "") return;
        settings.enrolFinger(finger.currentText, fingerPin.text);
        fingerPin.text = "";
    }
    function recordFace() {
        if (busy || facePin.text === "") return;
        faceTested = false;
        settings.enrolFace(facePin.text);
        facePin.text = "";
    }
    // The last face action was the test, so a miss is not called a wrong PIN.
    property bool faceTested: false

    component Words: Text {
        width: parent ? parent.width : 0
        visible: text !== ""
        color: "#fcfcfc"
        font.pixelSize: 14
        lineHeight: 1.2
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
    }
    component Secret: TextField {
        width: 280
        echoMode: TextInput.Password
        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        placeholderTextColor: "#a1a9b1"
        color: "#fcfcfc"
        Accessible.name: placeholderText
        background: Rectangle { color: "#31363b"; border.color: parent.activeFocus ? "#3daee9" : "#4d5459"; radius: 3 }
    }
    component Push: Button {
        id: push
        property bool main: false
        opacity: enabled ? 1 : 0.5
        Keys.onReturnPressed: clicked()
        Keys.onEnterPressed: clicked()
        contentItem: Text { text: push.text; color: "#fcfcfc"; font.pixelSize: 14; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
        background: Rectangle {
            implicitWidth: 96; implicitHeight: 32; radius: 3
            color: push.main ? "#1d6fa5" : "#31363b"
            border.color: push.activeFocus ? "#fcfcfc" : push.main ? "#3daee9" : "#4d5459"
        }
    }

    Text {
        id: title
        objectName: "heading"
        anchors { top: parent.top; left: parent.left; right: parent.right; margins: 28 }
        text: setup.heading
        color: "#fcfcfc"
        font { pixelSize: 24; bold: true }
    }

    Flickable {
        id: page
        anchors { top: title.bottom; topMargin: 18; left: parent.left; right: parent.right; leftMargin: 28; rightMargin: 28; bottom: buttons.top; bottomMargin: 12 }
        contentHeight: body.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
            id: body
            width: page.width
            spacing: 12

            Words {
                objectName: "not-running"
                visible: !setup.reachable
                color: "#ffb86c"
                text: "Linux Hello is not running, so nothing can be set up now. Your account password works as always."
            }

            Column { // welcome
                width: parent.width; spacing: 12; visible: setup.step === "welcome"
                Words { text: "Linux Hello lets you prove who you are with a PIN, a finger or your face instead of your account password, and keeps your passkeys: keys that sign you in to websites without a password." }
                Words { text: "It takes a minute or two. You choose a PIN first; everything else is up to you." }
                Words { text: "Your account password keeps working everywhere." }
            }

            Column { // pin
                width: parent.width; spacing: 12; visible: setup.step === "pin"
                Words { objectName: "pin-why"; text: setup.hasPin ? "You have a PIN. It is checked by a chip in this computer, the TPM, and stored nowhere." : "Everything else rests on the PIN: it works when your finger or your face does not. It is checked by a chip in this computer, the TPM, and stored nowhere. It belongs to this computer only, so choose one that you use nowhere else." }
                Words { text: setup.hasPin ? "" : Pin.rulesSentence(setup.settings.rulesJson); color: "#a1a9b1" }
                Secret { id: newPin; objectName: "new-pin"; visible: !setup.hasPin; placeholderText: "PIN"; onAccepted: again.forceActiveFocus() }
                Secret { id: again; objectName: "again"; visible: !setup.hasPin; placeholderText: "The same PIN again"; onAccepted: setup.savePin() }
                Push {
                    objectName: "set-pin"; text: "Set PIN"; main: true; visible: !setup.hasPin
                    enabled: !setup.busy && newPin.text !== "" && again.text !== "" && setup.pinProblem === ""
                    onClicked: setup.savePin()
                }
                Words { objectName: "pin-said"; text: setup.pinProblem !== "" ? setup.pinProblem : Pin.resultText(setup.settings.pinResult) }
                Words { visible: setup.hasPin === true; text: "If you forget it you can start over on the Linux Hello page in System Settings, but the passkeys kept in this computer are then lost." }
            }

            Column { // finger
                width: parent.width; spacing: 12; visible: setup.step === "finger"
                Words { text: setup.fingers !== null && setup.fingers.length > 0 ? "Recorded: " + setup.fingers.map(Fingers.fingerWords).join(", ") + ". You can record another." : "Record a finger, and a touch of the sensor does what the PIN does. Choose the finger and type your PIN, so that nobody else can add theirs." }
                ComboBox {
                    id: finger
                    objectName: "finger"
                    width: 280
                    model: Fingers.addable(setup.settings.fingersJson)
                    displayText: Fingers.fingerWords(currentText)
                    // The right index finger, which most people use.
                    onModelChanged: currentIndex = Math.max(0, model.indexOf("right-index-finger"))
                    indicator: Text { x: finger.width - width - 12; anchors.verticalCenter: parent.verticalCenter; text: "▾"; color: "#fcfcfc"; font.pixelSize: 14 }
                    palette { button: "#31363b"; buttonText: "#fcfcfc"; window: "#31363b"; text: "#fcfcfc"; light: "#4d5459"; midlight: "#3b4550" }
                    delegate: ItemDelegate {
                        required property string modelData
                        width: 280
                        contentItem: Text { text: Fingers.fingerWords(modelData); color: "#fcfcfc"; font.pixelSize: 14 }
                        background: Rectangle { color: parent.hovered || parent.activeFocus ? "#3b4550" : "#31363b" }
                    }
                }
                Secret { id: fingerPin; objectName: "finger-pin"; placeholderText: "Your PIN"; enabled: !setup.busy; onAccepted: setup.recordFinger() }
                Push { objectName: "record-finger"; text: "Record"; main: true; enabled: !setup.busy && fingerPin.text !== ""; onClicked: setup.recordFinger() }
                Words { objectName: "finger-said"; font.bold: true; text: (setup.settings.fingerResult === "recording" && Fingers.stepText(setup.settings.fingerProgress)) || Fingers.resultText(setup.settings.fingerResult) }
            }

            Column { // face
                width: parent.width; spacing: 12; visible: setup.step === "face"
                Words { text: setup.face ? "Your face is set up. You can test it, or record it again." : "Record your face, and Linux Hello can sign you in when you look at the camera. A passkey always asks for the PIN or a finger as well, because a face can be seen without you doing anything." }
                Secret { id: facePin; objectName: "face-pin"; placeholderText: "Your PIN"; enabled: !setup.busy; onAccepted: setup.recordFace() }
                Row {
                    spacing: 8
                    Push { objectName: "record-face"; text: setup.face ? "Record again" : "Record"; main: true; enabled: !setup.busy && facePin.text !== ""; onClicked: setup.recordFace() }
                    Push { objectName: "test-face"; text: "Test"; visible: setup.face === true; enabled: !setup.busy; onClicked: { setup.faceTested = true; setup.settings.testFace(); } }
                }
                Words { objectName: "face-said"; font.bold: true; text: setup.faceTested ? Face.resultText(setup.settings.faceResult) : Face.recordingResultText(setup.settings.faceResult) }
            }

            Column { // done
                width: parent.width; spacing: 12; visible: setup.step === "done"
                Words { objectName: "summary"; text: setup.fingers !== null && setup.fingers.length > 0 && setup.face ? "Your PIN, a finger and your face are set up." : setup.fingers !== null && setup.fingers.length > 0 ? "Your PIN and a finger are set up." : setup.face ? "Your PIN and your face are set up." : "Your PIN is set up." }
                Words { text: "Passkeys: when a website offers to make a passkey, choose \"security key\". A Linux Hello window then asks for your PIN or your finger. Keep a second way to sign in to each website." }
                Words { text: "Lock screen and sudo: if they do not ask for your PIN yet, the administrator of this computer can turn that on with \"sudo linuxhello-pam enable unlock sudo\"." }
                Words { text: "You can open this window again from the application menu, to add a finger or your face later." }
            }
        }
    }

    Row {
        id: buttons
        anchors { right: parent.right; bottom: parent.bottom; margins: 28 }
        spacing: 8
        Push { objectName: "later"; text: setup.hasPin ? "Close" : "Not now"; visible: setup.step !== "done"; enabled: !setup.busy; onClicked: setup.finished() }
        Push {
            id: next
            objectName: "next"
            text: Steps.onward(setup.step, setup.fingers, setup.face)
            // The PIN step has its own main button until there is a PIN.
            main: setup.step === "welcome" || setup.step === "done" || (setup.step === "pin" && setup.hasPin === true)
            enabled: setup.mayGoOn && (setup.reachable || setup.step === "done")
            onClicked: setup.goOn()
        }
    }
}
