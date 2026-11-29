package nl.resync.supaauthz;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;

/**
 * A FlowLayout that asks for the height of all its rows.
 *
 * <p>FlowLayout wraps its children when they do not fit on one row, but its preferred height
 * is always that of a single row. In the NORTH slot of a BorderLayout that cuts every wrapped
 * row off, so buttons at the end of a toolbar disappear in a window that is not wide enough.
 * This layout reports the height the rows need at the width the container is about to get,
 * which is its parent's width (minus the parent's insets) for a panel that spans its parent.
 */
final class WrapLayout extends FlowLayout {

    WrapLayout(int align) {
        super(align);
    }

    @Override public Dimension preferredLayoutSize(Container target) {
        return size(target, true);
    }

    @Override public Dimension minimumLayoutSize(Container target) {
        Dimension d = size(target, false);
        d.width = 0; // may always be made narrower: the rows wrap
        return d;
    }

    private Dimension size(Container target, boolean preferred) {
        synchronized (target.getTreeLock()) {
            Insets in = target.getInsets();
            int available = availableWidth(target) - in.left - in.right - 2 * getHgap();
            int rowWidth = 0, rowHeight = 0, width = 0, height = 0;
            for (Component c : target.getComponents()) {
                if (!c.isVisible()) continue;
                Dimension d = preferred ? c.getPreferredSize() : c.getMinimumSize();
                if (rowWidth > 0 && rowWidth + getHgap() + d.width > available) {
                    width = Math.max(width, rowWidth);
                    height += rowHeight + getVgap();
                    rowWidth = 0;
                    rowHeight = 0;
                }
                rowWidth += (rowWidth > 0 ? getHgap() : 0) + d.width;
                rowHeight = Math.max(rowHeight, d.height);
            }
            width = Math.max(width, rowWidth);
            height += rowHeight;
            return new Dimension(width + in.left + in.right + 2 * getHgap(),
                    height + in.top + in.bottom + 2 * getVgap());
        }
    }

    /** The width the rows may use; unlimited while nothing has been laid out yet. */
    private static int availableWidth(Container target) {
        Container parent = target.getParent();
        if (parent != null && parent.getWidth() > 0) {
            // The parent already has its new size while it lays this container out.
            Insets pin = parent.getInsets();
            return parent.getWidth() - pin.left - pin.right;
        }
        return target.getWidth() > 0 ? target.getWidth() : Integer.MAX_VALUE / 2;
    }
}
