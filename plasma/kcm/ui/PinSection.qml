// The PIN section (#455): the first-run steps and a first PIN when none is set, a change when one
// is. The rules show before typing; two different new PINs, or a PIN that breaks a rule, are
// refused before the Agent is asked. The PIN goes to the Agent only through AgentSettings, which
// sends it over the PIN socket (ADR-0021).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "pin.js" as Pin

ColumnLayout {
    id: section
    required property var settings
    readonly property var hasPin: Pin.isSet(settings.pinJson)
    readonly property string problem: newPin.text === "" ? "" : Pin.problem(newPin.text, again.text, settings.rulesJson)
    spacing: Kirigami.Units.smallSpacing

    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        visible: section.hasPin === false
        text: "You have no PIN yet. The PIN is the root of Linux Hello: your face and your fingers only work once it is set, and it keeps working when they do not. Choose one below; it is checked by your computer's TPM and never stored."
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Pin.rulesSentence(section.settings.rulesJson)
        visible: text !== ""
    }
    Kirigami.FormLayout {
        Layout.fillWidth: true
        Kirigami.PasswordField {
            placeholderText: ""
            id: current
            Kirigami.FormData.label: "Current PIN:"
            visible: section.hasPin === true
        }
        Kirigami.PasswordField {
            placeholderText: ""
            id: newPin
            Kirigami.FormData.label: section.hasPin ? "New PIN:" : "PIN:"
        }
        Kirigami.PasswordField {
            placeholderText: ""
            id: again
            Kirigami.FormData.label: "Again:"
        }
        QQC2.Button {
            text: section.hasPin ? "Change PIN" : "Set PIN"
            enabled: newPin.text !== "" && section.problem === "" && section.settings.pinResult !== "running"
                     && (section.hasPin !== true || current.text !== "")
            onClicked: {
                if (section.hasPin) section.settings.changePin(current.text, newPin.text);
                else section.settings.setPin(newPin.text);
                current.text = ""; newPin.text = ""; again.text = "";
            }
        }
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: section.problem !== "" ? section.problem : Pin.resultText(section.settings.pinResult)
        visible: text !== ""
    }
}
