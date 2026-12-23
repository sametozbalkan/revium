//! Pure deterministic cursor-stack paging state for the Desktop Functions browser.

pub(super) const PAGE_SIZES: [usize; 3] = [100, 250, 500];
pub(super) const DEFAULT_PAGE_SIZE: usize = 250;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PageState {
    pub page_size: usize,
    page_index: usize,
    after_stack: Vec<Option<u64>>,
}

impl Default for PageState {
    fn default() -> Self {
        Self {
            page_size: DEFAULT_PAGE_SIZE,
            page_index: 0,
            after_stack: vec![None],
        }
    }
}

impl PageState {
    /// Exclusive VA cursor used to request the current page.
    pub(super) fn current_after(&self) -> Option<u64> {
        self.after_stack.get(self.page_index).copied().flatten()
    }

    /// 1-based page number for display.
    pub(super) fn page_number(&self) -> usize {
        self.page_index + 1
    }

    /// Whether a previous page exists in the cursor stack.
    pub(super) fn can_prev(&self) -> bool {
        self.page_index > 0
    }

    /// Advance to the next page using the exclusive cursor returned by the backend.
    pub(super) fn go_next(&mut self, next_after: Option<u64>) -> bool {
        let Some(cursor) = next_after else {
            return false;
        };
        if self.after_stack.len() > self.page_index + 1 {
            self.after_stack.truncate(self.page_index + 1);
        }
        self.after_stack.push(Some(cursor));
        self.page_index += 1;
        true
    }

    /// Return to the previous page while preserving the `[None]` base cursor invariant.
    pub(super) fn go_prev(&mut self) -> bool {
        if self.page_index == 0 {
            return false;
        }
        self.page_index -= 1;
        self.after_stack.truncate(self.page_index + 1);
        true
    }

    /// Update the page size when it changes to a supported preset, resetting to page 1.
    pub(super) fn set_page_size(&mut self, size: usize) -> bool {
        if size == self.page_size || !PAGE_SIZES.contains(&size) {
            return false;
        }
        self.page_size = size;
        self.reset();
        true
    }

    /// Reset navigation back to the first page (`after = None`).
    pub(super) fn reset(&mut self) {
        self.page_index = 0;
        self.after_stack.clear();
        self.after_stack.push(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_boundary_guards() {
        let mut state = PageState::default();
        assert_eq!(state.page_size, 250);
        assert_eq!(state.page_number(), 1);
        assert_eq!(state.current_after(), None);
        assert!(!state.can_prev());
        assert!(!state.go_prev());
        assert!(!state.go_next(None));
        assert_eq!(state.page_number(), 1);
    }

    #[test]
    fn prev_next_cursor_stack_round_trips_losslessly() {
        let mut state = PageState::default();
        assert!(state.go_next(Some(0x4010f0)));
        assert_eq!(state.page_number(), 2);
        assert_eq!(state.current_after(), Some(0x4010f0));
        assert!(state.can_prev());

        assert!(state.go_next(Some(0x4020e0)));
        assert_eq!(state.page_number(), 3);
        assert_eq!(state.current_after(), Some(0x4020e0));
        assert!(!state.go_next(None));
        assert_eq!(state.page_number(), 3);

        assert!(state.go_prev());
        assert_eq!(state.page_number(), 2);
        assert_eq!(state.current_after(), Some(0x4010f0));

        assert!(state.go_prev());
        assert_eq!(state.page_number(), 1);
        assert_eq!(state.current_after(), None);
        assert!(!state.can_prev());
        assert!(!state.go_prev());
    }

    #[test]
    fn set_page_size_and_reset_clear_cursor_stack() {
        let mut state = PageState::default();
        assert!(state.go_next(Some(0x1000)));
        assert!(state.go_next(Some(0x2000)));
        assert_eq!(state.page_number(), 3);

        // Selecting the same size or an unsupported size is a no-op.
        assert!(!state.set_page_size(DEFAULT_PAGE_SIZE));
        assert!(!state.set_page_size(42));
        assert_eq!(state.page_number(), 3);
        assert_eq!(state.current_after(), Some(0x2000));

        // Changing to a valid preset resets cursor stack and page number.
        assert!(state.set_page_size(100));
        assert_eq!(state.page_size, 100);
        assert_eq!(state.page_number(), 1);
        assert_eq!(state.current_after(), None);
        assert!(!state.can_prev());

        assert!(state.go_next(Some(0x3000)));
        assert_eq!(state.page_number(), 2);
        state.reset();
        assert_eq!(state.page_size, 100);
        assert_eq!(state.page_number(), 1);
        assert_eq!(state.current_after(), None);
        assert!(!state.can_prev());
    }
}
