package nl.resync.supaauthz;

import org.junit.Test;

import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class WrapLayoutTest {

    /** A toolbar of six 100x20 boxes in the NORTH slot of a parent of the given width. */
    private static JPanel[] toolbarIn(int parentWidth) {
        JPanel bar = new JPanel(new WrapLayout(FlowLayout.LEFT));
        for (int i = 0; i < 6; i++) {
            JPanel box = new JPanel();
            box.setPreferredSize(new Dimension(100, 20));
            bar.add(box);
        }
        JPanel parent = new JPanel(new BorderLayout());
        parent.add(bar, BorderLayout.NORTH);
        parent.add(new JPanel(), BorderLayout.CENTER);
        parent.setSize(parentWidth, 400);
        parent.doLayout();
        bar.doLayout();
        return new JPanel[]{parent, bar};
    }

    private static int rows(JPanel bar) {
        java.util.Set<Integer> ys = new java.util.TreeSet<>();
        for (Component c : bar.getComponents()) ys.add(c.getY());
        return ys.size();
    }

    @Test
    public void oneRowWhenEverythingFits() {
        JPanel bar = toolbarIn(1000)[1];
        assertEquals(1, rows(bar));
        assertEquals(20 + 2 * 5, bar.getHeight()); // one row plus FlowLayout's default 5px gap above and below
    }

    @Test
    public void aNarrowWindowGetsTheHeightOfAllRows() {
        JPanel bar = toolbarIn(350)[1]; // three boxes per row
        assertEquals(2, rows(bar));
        assertEquals(2 * 20 + 5 + 2 * 5, bar.getHeight());
        for (Component c : bar.getComponents()) {
            assertTrue("box is cut off: " + c.getBounds(), c.getY() + c.getHeight() <= bar.getHeight());
        }
    }

    @Test
    public void aPlainFlowLayoutWouldCutTheSecondRowOff() {
        // The behaviour this class replaces, pinned down so the reason for it stays visible.
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        for (int i = 0; i < 6; i++) {
            JPanel box = new JPanel();
            box.setPreferredSize(new Dimension(100, 20));
            bar.add(box);
        }
        JPanel parent = new JPanel(new BorderLayout());
        parent.add(bar, BorderLayout.NORTH);
        parent.setSize(350, 400);
        parent.doLayout();
        bar.doLayout();
        assertEquals(30, bar.getHeight());
        assertTrue(bar.getComponent(5).getY() >= bar.getHeight());
    }

    @Test
    public void hiddenChildrenTakeNoRoom() {
        JPanel[] p = toolbarIn(350);
        for (int i = 3; i < 6; i++) p[1].getComponent(i).setVisible(false);
        p[0].doLayout();
        assertEquals(30, p[1].getHeight());
    }
}
