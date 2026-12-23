// What the passkey prompt shows: which website asks, which of several accounts to use, what the
// person can do now, a field for the PIN and a way to refuse (ADR-0020; ADR-0034). Part of the Prompt UI (C4 component promptUi).
//
// `request` is the PasskeyRequest object of the Agent Link plugin, or any object with the same
// properties and calls (the tests use a plain QtObject). The prompt decides nothing: a touch goes
// from the reader to the Agent, and the Agent has the TPM check the PIN. So there is no button that
// confirms. The only text from outside is the website's name and the account names, shown as plain
// text. The picked account stays on screen, so that the person sees a choice they did not make.
import QtQuick
import QtQuick.Controls.Basic

Rectangle {
    id: prompt
    objectName: "prompt"

    // website, phase, fingerprint, pin, accountsJson, chosen, secondPasskey; load(), choose(number),
    // askMethods(), refuse(), sendPin(pin).
    required property var request

    // The window must close: nothing waits any more, or the person refused.
    signal finished()

    readonly property bool waiting: request.phase === "waiting"
    // Whether the request is shown and has not ended, as far as the window knows.
    readonly property bool open: waiting || request.phase === "sending" || request.phase === "sent"
    // Also while the PIN is checked: the Agent lets a refusal win over it. Not while an answer is on
    // its way.
    readonly property bool refusable: waiting || request.phase === "sent"

    // The accounts to pick from; empty when there is nothing to pick.
    readonly property var accounts: request.accountsJson ? JSON.parse(request.accountsJson) : []
    readonly property bool choosing: waiting && accounts.length > 0 && request.chosen < 0
    readonly property var picked: accounts[request.chosen]

    // How an account is called on its button and after the choice.
    function title(account) {
        return account.name || account.displayName || "Account without a name";
    }
    // What tells two accounts with the same name apart.
    function detail(account) {
        var made = "Passkey made on " + Qt.formatDate(new Date(account.createdAt * 1000), Qt.ISODate);
        var other = account.name ? account.displayName : "";
        return other && other !== account.name ? other + " · " + made : made;
    }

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

    // Reports the account once: the Agent takes one choice for a request.
    property bool reported: false
    function choose(number) {
        if (!choosing || reported) return;
        reported = true;
        request.choose(number);
    }

    // What the person can do now, in one sentence.
    readonly property string hint: request.phase === "" ? "Asking Linux Hello…"
        : request.phase === "sending" || request.phase === "sent" ? "Checking…"
        : !waiting ? ""
        : choosing ? "Choose the account to sign in with."
        : request.fingerprint && request.pin ? "Touch the fingerprint sensor, or type your PIN."
        : request.fingerprint ? "Touch the fingerprint sensor."
        : request.pin ? "Type your Linux Hello PIN."
        : "Waiting for Linux Hello…"

    // Asks at once when the request is there, and then every second: the reader can stop.
    Timer {
        interval: 1000
        // Nothing can answer before the account is picked.
        running: prompt.waiting && !prompt.choosing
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
            objectName: "account"
            visible: !!prompt.picked
            text: prompt.picked ? "Account: " + prompt.title(prompt.picked) : ""
            textFormat: Text.PlainText
            // No taller than the list it takes the place of: the window keeps the size it opened with.
            wrapMode: Text.WrapAnywhere
            maximumLineCount: 2
            elide: Text.ElideRight
            width: parent.width
            color: "#fcfcfc"
            font.pixelSize: 15
        }
        // A reminder the policy asks for (ADR-0018). It asks for nothing here and stops nothing.
        Rectangle {
            objectName: "reminder"
            visible: prompt.request.secondPasskey
            width: parent.width
            height: reminder.implicitHeight + 16
            color: "#2a3140"
            border.color: "#3daee9"
            radius: 3
            Text {
                id: reminder
                objectName: "reminderText"
                anchors { left: parent.left; right: parent.right; margins: 10; verticalCenter: parent.verticalCenter }
                text: "Make a second passkey for this website on another device too, such as your phone. If this computer is lost or reset, you can then still sign in."
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: "#fcfcfc"
                font.pixelSize: 13
            }
        }
        Text {
            objectName: "hint"
            text: prompt.hint
            width: parent.width
            wrapMode: Text.WordWrap
            color: "#fcfcfc"
            font.pixelSize: 14
        }
        ListView {
            id: list
            objectName: "accounts"
            visible: prompt.choosing
            width: parent.width
            // Four accounts; more of them scroll.
            height: Math.min(contentHeight, 4 * 52 - 6)
            clip: true
            spacing: 6
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
            focus: prompt.choosing
            keyNavigationEnabled: true
            model: prompt.accounts
            delegate: AbstractButton {
                id: row
                required property var modelData
                required property int index
                objectName: "account" + index
                width: ListView.view.width
                height: 46
                Accessible.name: prompt.title(modelData) + ", " + prompt.detail(modelData)
                onClicked: prompt.choose(index)
                Keys.onReturnPressed: prompt.choose(index)
                Keys.onEnterPressed: prompt.choose(index)
                background: Rectangle {
                    color: row.hovered || row.ListView.isCurrentItem ? "#3b4550" : "#31363b"
                    border.color: row.ListView.isCurrentItem ? "#3daee9" : "#4d5459"
                    radius: 3
                }
                contentItem: Column {
                    leftPadding: 8
                    rightPadding: 8
                    topPadding: 5
                    Text {
                        objectName: "title"
                        text: prompt.title(row.modelData)
                        textFormat: Text.PlainText
                        elide: Text.ElideMiddle
                        width: parent.width - 16
                        color: "#fcfcfc"
                        font.pixelSize: 14
                    }
                    Text {
                        objectName: "detail"
                        text: prompt.detail(row.modelData)
                        textFormat: Text.PlainText
                        elide: Text.ElideMiddle
                        width: parent.width - 16
                        color: "#a1a9b1"
                        font.pixelSize: 12
                    }
                }
            }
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
                visible: prompt.waiting && !prompt.choosing && prompt.request.pin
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
