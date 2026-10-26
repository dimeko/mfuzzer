use std::borrow::Cow;

use libafl::inputs::{HasMutatorBytes, ResizableMutator};
use libafl::mutators::{MutationResult, Mutator};
use libafl::state::HasRand;
use libafl::Error;
use libafl_bolts::rands::Rand;
use libafl_bolts::Named;
use libafl::corpus::CorpusId;

/// A mutator that replaces the whole input with random bytes, of a length requested on every mutation.
///
/// The length is requested from `size_fn`, which is called before each mutation (so before each
/// execution of the mutated input) with the fuzzer state, e.g.:
///
/// ```ignore
/// RandBytesMutator::new(|_state| 64)                                  // always 64 bytes
/// RandBytesMutator::new(|state| state.rand_mut().between(1, 512))     // random length in [1, 512]
/// ```
// Not wired into the fuzzer at the moment (see the commented out import in fuzzer.rs)
#[allow(dead_code)]
#[derive(Debug)]
pub struct RandBytesMutator<F> {
    size_fn: F,
}

#[allow(dead_code)]
impl<F> RandBytesMutator<F> {
    /// Create a new [`RandBytesMutator`] that asks `size_fn` for the input length on every mutation
    pub fn new(size_fn: F) -> Self {
        Self { size_fn }
    }
}

impl<F> Named for RandBytesMutator<F> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("RandBytesMutator");
        &NAME
    }
}

impl<I, S, F> Mutator<I, S> for RandBytesMutator<F>
where
    I: HasMutatorBytes + ResizableMutator<u8>,
    S: HasRand,
    F: FnMut(&mut S) -> usize,
{
    fn mutate(&mut self, state: &mut S, input: &mut I) -> Result<MutationResult, Error> {
        let size = (self.size_fn)(state);
        input.resize(size, 0);
        // Fill 8 bytes per random number
        for chunk in input.mutator_bytes_mut().chunks_mut(8) {
            let random = state.rand_mut().next().to_le_bytes();
            chunk.copy_from_slice(&random[..chunk.len()]);
        }
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl::corpus::InMemoryCorpus;
    use libafl::inputs::BytesInput;
    use libafl::state::StdState;
    use libafl_bolts::rands::StdRand;

    #[test]
    fn mutates_to_the_requested_size() {
        let mut state = StdState::new(
            StdRand::with_seed(0),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut (),
            &mut (),
        )
        .unwrap();
        let sizes = [0, 1, 7, 8, 9, 1000];
        let mut requested = sizes.iter().copied();
        let mut mutator = RandBytesMutator::new(|_: &mut _| requested.next().unwrap());

        let mut input = BytesInput::new(vec![0xaa; 16]);
        for size in sizes {
            mutator.mutate(&mut state, &mut input).unwrap();
            assert_eq!(input.mutator_bytes().len(), size);
        }
        // 1000 random bytes are not all equal
        assert!(input.mutator_bytes().iter().any(|b| *b != input.mutator_bytes()[0]));
    }
}
