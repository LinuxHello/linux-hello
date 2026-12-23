// The passkey file section (#704): sets up the file that holds the passkeys a person can copy to
// another computer (ADR-0035). It asks for the PIN and the file's password, for a new file twice. Both
// go to the Agent only through AgentSettings, which sends them over the PIN socket (ADR-0021).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "passkeyfile.js" as PasskeyFile

ColumnLayout {
    id: section
    required property var settings
    readonly property bool isThere: PasskeyFile.exists(settings.passkeyFileJson) === true
    readonly property string problem: password.text === "" ? "" : PasskeyFile.problem(password.text, again.text, settings.passkeyFileJson)
    spacing: Kirigami.Units.smallSpacing

    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: PasskeyFile.introduction(section.settings.passkeyFileJson)
    }
    Kirigami.FormLayout {
        Layout.fillWidth: true
        Kirigami.PasswordField {
            placeholderText: ""
            id: pin
            Kirigami.FormData.label: "PIN:"
        }
        Kirigami.PasswordField {
            placeholderText: ""
            id: password
            Kirigami.FormData.label: "Password of the file:"
        }
        Kirigami.PasswordField {
            placeholderText: ""
            id: again
            Kirigami.FormData.label: "Again:"
            visible: !section.isThere
        }
        QQC2.Button {
            text: section.isThere ? "Use this file" : "Make the file"
            enabled: pin.text !== "" && password.text !== "" && section.problem === "" && section.settings.passkeyFileResult !== "running"
            onClicked: {
                section.settings.setPasskeyFile(pin.text, password.text);
                pin.text = ""; password.text = ""; again.text = "";
            }
        }
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: section.problem !== "" ? section.problem : PasskeyFile.resultText(section.settings.passkeyFileResult)
        visible: text !== ""
    }
}
