// The status section (#454): each condition the Agent reports for the person, in the page's own
// words, with its severity. Nothing when there is none.
import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "status.js" as Status

ColumnLayout {
    id: section
    property string statusJson: "null"
    spacing: Kirigami.Units.smallSpacing
    visible: repeater.count > 0

    Repeater {
        id: repeater
        model: Status.rows(section.statusJson)
        delegate: Kirigami.InlineMessage {
            required property var modelData
            Layout.fillWidth: true
            visible: true
            type: modelData.severity === "severe" ? Kirigami.MessageType.Error : Kirigami.MessageType.Warning
            text: modelData.text
        }
    }
}
