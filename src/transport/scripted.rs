use super::{CancellationToken, Interrupt, OperationId, Transport, TransportError};
use std::{collections::VecDeque, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub enum Transfer {
    Command(Vec<u8>),
    Interrupt(OperationId),
    Image,
}

pub struct ScriptStep {
    pub transfer: Transfer,
    pub delay: Duration,
    pub result: Result<Vec<u8>, TransportError>,
}

pub struct ScriptedTransport {
    steps: VecDeque<ScriptStep>,
}

impl ScriptedTransport {
    pub fn new(steps: impl IntoIterator<Item = ScriptStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
        }
    }

    pub fn remaining(&self) -> usize {
        self.steps.len()
    }

    async fn run(
        &mut self,
        transfer: Transfer,
        cancel: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, TransportError> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(TransportError::Cancelled);
        }
        if self
            .steps
            .front()
            .is_none_or(|step| step.transfer != transfer)
        {
            return Err(TransportError::UnexpectedScriptStep);
        }
        let step = self.steps.pop_front().unwrap();
        if !step.delay.is_zero() {
            if let Some(cancel) = cancel {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(TransportError::Cancelled),
                    () = tokio::time::sleep(step.delay) => {}
                }
            } else {
                tokio::time::sleep(step.delay).await;
            }
        }
        step.result
    }
}

impl Transport for ScriptedTransport {
    async fn command(&mut self, bytes: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.run(Transfer::Command(bytes.to_vec()), None).await
    }

    async fn interrupt(
        &mut self,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> Result<Interrupt, TransportError> {
        let bytes = self
            .run(Transfer::Interrupt(operation), Some(cancel))
            .await?;
        Ok(Interrupt { operation, bytes })
    }

    async fn image(&mut self, cancel: &CancellationToken) -> Result<Vec<u8>, TransportError> {
        self.run(Transfer::Image, Some(cancel)).await
    }
}
