package nl.resync.supaauthz;

import javax.swing.BorderFactory;
import javax.swing.JTextArea;
import javax.swing.UIManager;
import java.awt.Font;

/**
 * Plain-text building blocks for the UI.
 *
 * <p>Burp has HTML rendering in Swing components switched off (since 2022.3, as a security
 * measure), so a label or tooltip that starts with an html tag is shown as its source: tags,
 * entities and all. Nothing in this extension therefore uses markup. Line breaks are real
 * newlines, which Burp's look and feel (FlatLaf) draws as separate lines in a tooltip, and
 * multi-line labels are read-only text areas.
 */
final class Ui {

    /** Longest tooltip line, in characters. */
    static final int TIP_WIDTH = 100;

    private Ui() { }

    /** Tooltip text wrapped to {@link #TIP_WIDTH}; null (no tooltip) for null or blank text. */
    static String tip(String text) {
        return tip(text, TIP_WIDTH);
    }

    /**
     * Wraps {@code text} to lines of at most {@code width} characters. Existing newlines are kept,
     * lines break at spaces, and a single word longer than a line (a URL, a token) is cut.
     */
    static String tip(String text, int width) {
        if (text == null || text.isBlank()) return null;
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (String paragraph : text.strip().split("\n", -1)) {
            if (out.length() > 0) out.append('\n');
            int lineLength = 0;
            for (String word : paragraph.strip().split(" +")) {
                while (word.length() > width) {
                    // Finish the current line first, then cut the word into full lines.
                    if (lineLength > 0) { out.append('\n'); lineLength = 0; }
                    out.append(word, 0, width).append('\n');
                    word = word.substring(width);
                }
                if (word.isEmpty()) continue;
                if (lineLength > 0 && lineLength + 1 + word.length() > width) {
                    out.append('\n');
                    lineLength = 0;
                }
                if (lineLength > 0) { out.append(' '); lineLength++; }
                out.append(word);
                lineLength += word.length();
            }
        }
        return out.toString();
    }

    /** A multi-line label: read-only text that looks like a label and breaks at its newlines. */
    static TextBlock note(String text) {
        TextBlock t = new TextBlock(false);
        t.setText(text);
        return t;
    }

    /** A label for longer text: breaks at newlines and, when {@code wrap} is set, at the edge. */
    static final class TextBlock extends JTextArea {
        private final float sizeDelta;

        TextBlock(boolean wrap) {
            this(wrap, 0f);
        }

        /** @param sizeDelta points added to the label font size (negative for small print) */
        TextBlock(boolean wrap, float sizeDelta) {
            this.sizeDelta = sizeDelta;
            setEditable(false);
            setFocusable(false);
            setOpaque(false);
            setLineWrap(wrap);
            setWrapStyleWord(true);
            setBorder(BorderFactory.createEmptyBorder());
            applyLabelFont();
        }

        /** Burp can switch theme and font size while running: follow the label font again. */
        @Override public void updateUI() {
            super.updateUI();
            applyLabelFont();
        }

        private void applyLabelFont() {
            Font f = UIManager.getFont("Label.font");
            if (f == null) return;
            setFont(sizeDelta == 0f ? f : f.deriveFont(Math.max(8f, f.getSize2D() + sizeDelta)));
        }
    }
}
