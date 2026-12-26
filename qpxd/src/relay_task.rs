use parking_lot::Mutex;
use tokio::task::JoinHandle;

#[derive(Default)]
pub(crate) struct RelayTask(Mutex<Option<JoinHandle<()>>>);

impl RelayTask {
    pub(crate) fn attach(&self, task: JoinHandle<()>) {
        *self.0.lock() = Some(task);
    }

    // A removed session must stop even before the first poll or while pacing a send.
    pub(crate) fn abort(&self) {
        if let Some(task) = self.0.lock().as_ref() {
            task.abort();
        }
    }

    pub(crate) async fn join(&self) -> Result<(), tokio::task::JoinError> {
        let task = self.0.lock().take();
        if let Some(task) = task
            && let Err(err) = task.await
            && !err.is_cancelled()
        {
            return Err(err);
        }
        Ok(())
    }
}
