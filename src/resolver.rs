//! Resolves an action's Git ref to the commit SHA it points at.

use std::collections::HashMap;
use std::sync::Mutex;

pub trait ShaResolver {
    /// The full commit SHA that `git_ref` (a tag or branch) of `repo` (owner/name) points at.
    fn resolve(&self, repo: &str, git_ref: &str) -> Result<String, String>;
}

/// Resolves refs through the GitHub REST API, caching answers for the run.
pub struct GithubResolver {
    token: Option<String>,
    cache: Mutex<HashMap<String, String>>,
}

impl GithubResolver {
    pub fn new(token: Option<String>) -> Self {
        Self {
            token,
            cache: Mutex::new(HashMap::new()),
        }
    }
}

impl ShaResolver for GithubResolver {
    fn resolve(&self, repo: &str, git_ref: &str) -> Result<String, String> {
        let key = format!("{repo}@{git_ref}");
        {
            let cache = self.cache.lock().map_err(|e| e.to_string())?;
            if let Some(sha) = cache.get(&key) {
                return Ok(sha.clone());
            }
        }

        let url = format!("https://api.github.com/repos/{repo}/commits/{git_ref}");
        let mut request = ureq::get(&url)
            .set("User-Agent", "workflow-warden")
            .set("Accept", "application/vnd.github+json");
        if let Some(token) = &self.token {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
        let body: serde_json::Value = request
            .call()
            .map_err(|e| format!("{repo}@{git_ref}: {e}"))?
            .into_json()
            .map_err(|e| e.to_string())?;
        let sha = body["sha"]
            .as_str()
            .ok_or_else(|| format!("{repo}@{git_ref}: no commit found"))?
            .to_string();

        let mut cache = self.cache.lock().map_err(|e| e.to_string())?;
        cache.insert(key, sha.clone());
        Ok(sha)
    }
}
