// The face sheet (#323, ADR-0027 point 3): whether the person's face is set up, recording it after
// the PIN, testing it, and deleting it. Hidden where the Agent cannot reach Howdy. The PIN goes to
// the Agent only through AgentSettings, which sends it over the PIN socket (ADR-0021); the page
// starts no program and shows no camera picture (ADR-0015).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "face.js" as Face

ColumnLayout {
    id: section
    required property var settings
    readonly property var hasFace: Face.hasFace(settings.faceJson)
    readonly property bool busy: Face.busy(settings.faceResult)
    // The last action was a recording, so that a wrong PIN is named as such.
    property bool lastWasRecording: false
    spacing: Kirigami.Units.smallSpacing

    QQC2.Label {
        objectName: "face-state"
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Face.stateText(section.settings.faceJson)
    }
    Kirigami.FormLayout {
        Layout.fillWidth: true
        Kirigami.PasswordField {
            id: pin
            placeholderText: ""
            Kirigami.FormData.label: "PIN:"
        }
        RowLayout {
            QQC2.Button {
                text: section.hasFace ? "Record again" : "Record"
                enabled: pin.text !== "" && !section.busy
                onClicked: {
                    section.lastWasRecording = true;
                    section.settings.enrolFace(pin.text);
                    pin.text = "";
                }
            }
            QQC2.Button {
                text: "Test"
                visible: section.hasFace === true
                enabled: !section.busy
                onClicked: { section.lastWasRecording = false; section.settings.testFace(); }
            }
            QQC2.Button {
                text: "Delete"
                visible: section.hasFace === true
                enabled: !section.busy
                onClicked: { section.lastWasRecording = false; section.settings.deleteFace(); }
            }
        }
    }
    QQC2.Label {
        objectName: "face-result"
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: section.lastWasRecording ? Face.recordingResultText(section.settings.faceResult)
                                       : Face.resultText(section.settings.faceResult)
        visible: text !== ""
    }
}
