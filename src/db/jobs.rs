use super::*;

impl Db {
    // =======================================================================
    // jobs
    // =======================================================================

    /// 总任务和全部子任务在同一事务中落库。仅子任务入队。
    pub async fn create_refresh_batch(
        &self,
        id: &str,
        children: &[(String, i64, String)],
        now: i64,
    ) -> worker::Result<()> {
        let conn = self.conn()?;
        let rows =
            serde_json::to_string(children).map_err(|e| worker::Error::RustError(e.to_string()))?;
        let total = children.len() as i64;
        conn.batch(vec![
            conn.prepare("INSERT INTO jobs (id,job_type,status,total,created_at,started_at,finished_at,result_msg)
                VALUES (?1,'refresh_all',iif(?2=0,'success','running'),?2,?3,?3,iif(?2=0,?3,NULL),iif(?2=0,'没有启用的账号',NULL))")
                .bind(&[j_text(id),j_i64(total),j_i64(now)])?,
            conn.prepare("INSERT INTO jobs (id,account_id,job_type,status,payload_json,parent_id,created_at)
                SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),'refresh_account','pending',
                       json_extract(value,'$[2]'),?,? FROM json_each(?)")
                .bind(&[j_text(id),j_i64(now),j_text(&rows)])?,
        ]).await?;
        Ok(())
    }

    pub async fn update_refresh_progress(&self, id: Option<&str>, now: i64) -> worker::Result<()> {
        self.exec(
            "WITH progress AS (
                SELECT child.parent_id, COUNT(*) AS done, SUM(child.status<>'success') AS failures, SUM(child.status='unconfirmed') AS uncertain
                FROM jobs parent JOIN jobs child ON child.parent_id=parent.id
                WHERE parent.job_type='refresh_all' AND (parent.status='running' OR parent.status='unconfirmed')
                  AND child.status IN ('success','failed','unconfirmed')
                  AND (?1 IS NULL OR parent.id=?1) GROUP BY child.parent_id
             )
             UPDATE jobs SET completed=p.done, failed=p.failures,
                finished_at=iif(p.done=total, ?2, NULL),
                status=CASE WHEN p.done<total THEN 'running' WHEN p.uncertain>0 THEN 'unconfirmed' WHEN p.failures>0 THEN 'failed' ELSE 'success' END,
                result_msg=printf('已刷新 %d/%d 个账号，失败 %d 个', p.done,total,p.failures),
                error_msg=CASE WHEN p.uncertain>0 THEN printf('%d 个账号刷新结果待确认',p.uncertain) WHEN p.failures>0 THEN printf('刷新完成，%d/%d 个账号失败',p.failures,total) END
             FROM progress AS p WHERE id=p.parent_id AND (completed<>p.done OR failed<>p.failures OR (status='unconfirmed' AND p.uncertain=0))",
            &[j_opt_text(id),j_i64(now)],
        ).await?;
        Ok(())
    }

    /// 单条条件插入，避免两个请求同时提交同一实例的电源操作。
    pub async fn create_job(
        &self,
        id: &str,
        account_id: Option<i64>,
        job_type: &str,
        payload_json: &str,
        now: i64,
    ) -> worker::Result<bool> {
        let inserted = self
            .exec(
                "INSERT INTO jobs (id,account_id,job_type,status,payload_json,created_at)
             SELECT ?1,?2,?3,'pending',?4,?5
             WHERE ?3 NOT IN ('start_instance','stop_instance','rotate_ip') OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE account_id=?2 AND status IN ('pending','running')
                  AND job_type IN ('start_instance','stop_instance','rotate_ip')
             )",
                &[
                    j_text(id),
                    j_opt_i64(account_id),
                    j_text(job_type),
                    j_text(payload_json),
                    j_i64(now),
                ],
            )
            .await?;
        Ok(inserted == 1)
    }

    /// 发送超时并不能证明消息未交付，已被领取的任务仍由原消费者完成。
    pub async fn cancel_pending(&self, id: &str, now: i64) -> worker::Result<bool> {
        Ok(self
            .exec(
                "UPDATE jobs SET status='failed',error_msg='队列提交失败，任务已取消',finished_at=?
             WHERE id=? AND status='pending'",
                &[j_i64(now), j_text(id)],
            )
            .await?
            > 0)
    }

    /// 消费者唯一一次领取，已执行和超时的任务均不能再次领取。
    pub async fn claim_job(&self, id: &str, now: i64, ttl: i64) -> worker::Result<bool> {
        Ok(self
            .exec(
                "UPDATE jobs SET status='running', started_at=?1, lease_until=?2
             WHERE id=?3 AND status='pending' AND created_at>=?4",
                &[
                    j_i64(now),
                    j_i64(now + ttl),
                    j_text(id),
                    j_i64(now - 600_000),
                ],
            )
            .await?
            > 0)
    }

    pub async fn get_job(&self, id: &str) -> worker::Result<Option<JobRow>> {
        self.query_first("SELECT * FROM jobs WHERE id = ?", &[j_text(id)])
            .await
    }

    pub async fn finish_job_success(&self, id: &str, detail: &str, now: i64) -> worker::Result<()> {
        self.exec(
            "UPDATE jobs SET status = 'success', error_msg=NULL, result_msg = ?, finished_at = ?
             WHERE id = ? AND status IN ('running','unconfirmed')",
            &[j_text(&truncate(detail, 500)), j_i64(now), j_text(id)],
        )
        .await?;
        Ok(())
    }

    pub async fn finish_job_failed(&self, id: &str, error: &str, now: i64) -> worker::Result<()> {
        self.exec(
            "UPDATE jobs SET status = 'failed', error_msg = ?, finished_at = ?
             WHERE id = ? AND status IN ('running','unconfirmed')",
            &[j_text(&truncate(error, 500)), j_i64(now), j_text(id)],
        )
        .await?;
        Ok(())
    }

    /// 租约到期无法证明云端操作已停止。保留原消费者写回最终结果的权利。
    pub async fn recover_jobs(&self, now: i64) -> worker::Result<usize> {
        self.exec(
            "UPDATE jobs SET status=iif(status='running','unconfirmed','failed'),
                error_msg=iif(status='running','执行超时，结果待确认，请刷新核对后再操作','排队超时，任务已取消'),
                finished_at=?1
             WHERE (status='running' AND job_type<>'refresh_all' AND lease_until<=?1)
                OR (status='pending' AND created_at<?2)",
            &[j_i64(now), j_i64(now - 600_000)],
        ).await
    }

    /// 只补发可收敛的后台任务，给正常队列留出投递时间。
    pub async fn pending_jobs(&self, now: i64) -> worker::Result<Vec<JobRow>> {
        self.query(
            "SELECT * FROM jobs WHERE status='pending' AND created_at<=?
               AND job_type IN ('refresh_account','verify_account','dns_sync')
             ORDER BY created_at LIMIT 100",
            &[j_i64(now - 30_000)],
        )
        .await
    }

    pub async fn job_counts(&self) -> worker::Result<(i64, i64, i64)> {
        #[derive(serde::Deserialize)]
        struct Count {
            status: String,
            n: i64,
        }
        let rows = self
            .query::<Count>(
                "SELECT status,COUNT(*) AS n FROM jobs
            WHERE status IN ('pending','running','unconfirmed') AND job_type<>'refresh_all'
            GROUP BY status",
                &[],
            )
            .await?;
        let count = |state: &str| {
            rows.iter()
                .find(|row| row.status == state)
                .map_or(0, |row| row.n)
        };
        Ok((count("pending"), count("running"), count("unconfirmed")))
    }

    pub async fn list_jobs(
        &self,
        account_id: Option<i64>,
        limit: u32,
    ) -> worker::Result<Vec<JobRow>> {
        let limit = limit.clamp(1, 50) as i64;
        match account_id {
            Some(id) => {
                self.query(
                    "SELECT * FROM jobs WHERE account_id = ? ORDER BY created_at DESC LIMIT ?",
                    &[j_i64(id), j_i64(limit)],
                )
                .await
            }
            None => {
                self.query(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                    &[j_i64(limit)],
                )
                .await
            }
        }
    }
}
