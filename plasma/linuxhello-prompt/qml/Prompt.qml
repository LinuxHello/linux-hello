// What the passkey prompt shows: which website asks, what the person can do now, a field for the
// PIN and a way to refuse (ADR-0020; ADR-0034). Part of the Prompt UI (C4 component promptUi).
//
// `request` is the PasskeyRequest object of the Agent Link plugin, or any object with the same
// properties and calls (the tests use a plain QtObject). The prompt decides nothing: a touch goes
// from the reader to the Agent, and the Agent has the TPM check the PIN. So there is no button that
// confirms, and the only text from outside is the website's name, shown as plain text.
import QtQuick
import QtQuick.Controls.Basic

Rectangle {
    id: prompt
    objectName: "prompt"

    // website, phase, fingerprint, pin; load(), askMethods(), refuse(), sendPin(pin).
    required property var request

    // The window must close: nothing waits any more, or the person refused.
    signal finished()

    readonly property bool waiting: request.phase === "waiting"
    // Whether the request is shown and has not ended, as far as the window knows.
    readonly property bool open: waiting || request.phase === "sending" || request.phase === "sent"
    // Also while the PIN is checked: the Agent lets a refusal win over it. Not while an answer is on
    // its way.
    readonly property bool refusable: waiting || request.phase === "sent"

    color: "#1d2433"
    implicitWidth: 440
    implicitHeight: content.implicitHeight + 48

    function refuse() {
        if (refusable) request.refuse();
        else if (!open) finished();
    }

    // Sends the PIN once. An empty field is left alone: a request takes one PIN only.
    function submit() {
        if (!waiting || !request.pin || field.text === "") return;
        var typed = field.text;
        field.text = "";
        request.sendPin(typed);
    }

    // What the person can do now, in one sentence.
    readonly property string hint: request.phase === "" ? "Asking Linux Hello…"
        : request.phase === "sending" || request.phase === "sent" ? "Checking…"
        : !waiting ? ""
        : request.fingerprint && request.pin ? "Touch the fingerprint sensor, or type your PIN."
        : request.fingerprint ? "Touch the fingerprint sensor."
        : request.pin ? "Type your Linux Hello PIN."
        : "Waiting for Linux Hello…"

    // Asks at once when the request is there, and then every second: the reader can stop.
    Timer {
        interval: 1000
        running: prompt.waiting
        repeat: true
        triggeredOnStart: true
        onTriggered: prompt.request.askMethods()
    }

    Connections {
        target: prompt.request
        function onPhaseChanged() {
            var phase = prompt.request.phase;
            if (phase === "failed" || phase === "refused") prompt.finished();
        }
        function onPinChanged() {
            if (prompt.request.pin) field.forceActiveFocus();
        }
    }

    Keys.onEscapePressed: refuse()

    Column {
        id: content
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.margins: 24
        spacing: 14

        Text {
            text: "A website asks for your passkey"
            color: "#a1a9b1"
            font.pixelSize: 13
        }
        Text {
            objectName: "website"
            text: prompt.request.website
            // Never read as markup, and never shortened: the end of the name says whose site it is.
            textFormat: Text.PlainText
            elide: Text.ElideNone
            wrapMode: Text.WrapAnywhere
            width: parent.width
            color: "#fcfcfc"
            font.pixelSize: 20
            font.bold: true
        }
        Text {
            objectName: "hint"
            text: prompt.hint
            width: parent.width
            wrapMode: Text.WordWrap
            color: "#fcfcfc"
            font.pixelSize: 14
        }
        Row {
            spacing: 6
            // The room is there before the field is, so the window does not grow once it is open. A
            // Column leaves out an item without a width.
            width: parent.width
            height: field.implicitHeight
            TextField {
                id: field
                objectName: "field"
                visible: prompt.waiting && prompt.request.pin
                width: 260
                echoMode: TextInput.Password
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                placeholderText: "PIN"
                placeholderTextColor: "#a1a9b1"
                color: "#fcfcfc"
                background: Rectangle { color: "#31363b"; border.color: "#4d5459"; radius: 3 }
                onAccepted: prompt.submit()
            }
            Button {
                objectName: "send"
                text: "Send PIN"
                visible: field.visible
                enabled: field.text !== ""
                opacity: enabled ? 1 : 0.5
                height: field.height
                onClicked: prompt.submit()
                palette.button: "#3daee9"
                palette.buttonText: "#fcfcfc"
            }
        }
        Button {
            objectName: "refuse"
            text: "Refuse"
            enabled: prompt.refusable
            onClicked: prompt.refuse()
            palette.button: "#31363b"
            palette.buttonText: "#fcfcfc"
        }
    }
}
