// The finger section (#323, ADR-0027 point 2): the recorded fingers, each with Delete; recording
// another after the PIN, with each touch shown as it happens. Hidden where the Agent cannot reach
// a fingerprint sensor. The PIN goes to the Agent only through AgentSettings, which sends it over
// the PIN socket (ADR-0021); the page starts no program.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "fingers.js" as Fingers

ColumnLayout {
    id: section
    required property var settings
    readonly property var enrolled: Fingers.enrolled(settings.fingersJson)
    readonly property bool busy: Fingers.busy(settings.fingerResult)
    spacing: Kirigami.Units.smallSpacing

    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        visible: section.enrolled !== null && section.enrolled.length === 0
        text: "No finger is recorded. Choose a finger, type your PIN and press Record; then touch the sensor until it is done."
    }
    Repeater {
        model: section.enrolled || []
        delegate: RowLayout {
            required property string modelData
            QQC2.Label { text: Fingers.fingerWords(modelData); Layout.fillWidth: true }
            QQC2.Button {
                text: "Delete"
                enabled: !section.busy
                onClicked: section.settings.deleteFinger(modelData)
            }
        }
    }
    Kirigami.FormLayout {
        Layout.fillWidth: true
        visible: Fingers.addable(section.settings.fingersJson).length > 0
        QQC2.ComboBox {
            id: finger
            Kirigami.FormData.label: "Finger:"
            model: Fingers.addable(section.settings.fingersJson)
            displayText: Fingers.fingerWords(currentText)
            delegate: QQC2.ItemDelegate { required property string modelData; text: Fingers.fingerWords(modelData) }
        }
        Kirigami.PasswordField {
            id: pin
            placeholderText: ""
            Kirigami.FormData.label: "PIN:"
        }
        QQC2.Button {
            text: "Record"
            enabled: pin.text !== "" && finger.currentText !== "" && !section.busy
            onClicked: {
                section.settings.enrolFinger(finger.currentText, pin.text);
                pin.text = "";
            }
        }
    }
    QQC2.Label {
        objectName: "finger-step"
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: section.settings.fingerResult === "recording" ? Fingers.stepText(section.settings.fingerProgress) : ""
        visible: text !== ""
    }
    QQC2.Label {
        objectName: "finger-result"
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Fingers.resultText(section.settings.fingerResult)
        visible: text !== ""
    }
}
