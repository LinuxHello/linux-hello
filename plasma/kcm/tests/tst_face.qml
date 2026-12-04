// The face sheet's logic and words (#323). Run with tests/run.sh.
import QtQuick
import QtTest
import "../ui/face.js" as Face

TestCase {
    name: "Face"

    function test_the_sheet_is_hidden_where_howdy_cannot_be_reached() {
        compare(Face.hasFace("null"), null);
        compare(Face.hasFace(""), null);
        compare(Face.stateText("null"), "");
        compare(Face.hasFace('{"has":true}'), true);
        compare(Face.hasFace('{"has":false}'), false);
    }

    function test_without_a_face_the_page_says_how_to_record_one() {
        verify(Face.stateText('{"has":false}').indexOf("Type your PIN and press Record") >= 0);
        verify(Face.stateText('{"has":true}').indexOf("Your face is set up") === 0);
    }

    function test_no_second_action_starts_while_one_runs() {
        verify(Face.busy("recording"));
        verify(Face.busy("testing"));
        verify(Face.busy("deleting"));
        verify(!Face.busy(""));
        verify(!Face.busy("recorded"));
        verify(!Face.busy("failure: no-face"));
    }

    function test_each_ending_has_its_own_words() {
        compare(Face.resultText(""), "");
        verify(Face.resultText("recorded").indexOf("Done.") === 0);
        compare(Face.resultText("recognised"), "Recognised. Your face works.");
        verify(Face.resultText("failure: no-face").indexOf("No face was seen") === 0);
        verify(Face.resultText("failure: too-dark").indexOf("only dark pictures") > 0);
        compare(Face.resultText("failure: not-recognised"), "Not recognised.");
        verify(Face.resultText("failure: not-infrared").indexOf("not an infrared camera") > 0);
        verify(Face.resultText("Unavailable").indexOf("Nothing was changed") > 0);
        compare(Face.resultText("odd"), "That did not work (odd).");
    }

    function test_a_wrong_pin_while_recording_is_named_as_the_pin() {
        compare(Face.recordingResultText("failure: not-recognised"), "The PIN is not right. No face was recorded.");
        compare(Face.recordingResultText("recorded"), Face.resultText("recorded"));
    }
}
