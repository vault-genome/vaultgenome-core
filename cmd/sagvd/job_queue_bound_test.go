// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/jobstore"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// Until 2026-12-26 nothing bounded how many jobs waited: whoever could
// submit could fill the authority's memory and its disk.

// refusedAsFull holds that a submission was answered 429 with the bound's
// own code.
func refusedAsFull(t *testing.T, resp *http.Response, body []byte) {
	t.Helper()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "%s", body)
	env := decodeErrorEnvelope(t, bytes.NewReader(body))
	require.Equal(t, CodeQueueFull, env.Error.Code)
	require.Contains(t, env.Error.Message, "queue.max_waiting")
}

// So many jobs wait and no more, whoever comes at one moment. A job that
// went to a worker waits no longer, and one put back for the next worker
// keeps the place it was accepted into.
func TestJobQueue_NoMoreWaitThanMay(t *testing.T) {
	t.Parallel()
	const most, came = 5, 40
	q := NewJobQueue(nil, time.Millisecond)
	q.SetMaxWaiting(most)
	ta := newTestAuthority(t, nil)

	start, answers := make(chan struct{}), make(chan bool, came)
	var done sync.WaitGroup
	for i := range came {
		done.Add(1)
		flow := ta.flow(t, fmt.Sprintf("req-%d", i), testGenomeID)
		go func() {
			defer done.Done()
			<-start
			leave, ok := q.Reserve()
			answers <- ok
			if !ok {
				return
			}
			defer leave()
			if _, err := q.Submit(fmt.Sprintf("job-%d", i), flow, testInfo(testGenomeID), aMinute); err != nil {
				t.Errorf("submit: %v", err)
			}
		}()
	}
	close(start)
	done.Wait()
	close(answers)
	taken := 0
	for ok := range answers {
		if ok {
			taken++
		}
	}
	require.Equal(t, taken, q.Depth(), "each place taken is a job that waits")
	require.LessOrEqual(t, taken, most)
	require.Positive(t, taken)

	for q.Depth() < most {
		submit(t, q, ta, fmt.Sprintf("req-more-%d", q.Depth()))
	}
	_, ok := q.Reserve()
	require.False(t, ok, "%d wait, and one more was let in", most)

	j, err := q.Next(t.Context())
	require.NoError(t, err)
	leave, ok := q.Reserve()
	require.True(t, ok, "a job went to a worker, and its place was not free")
	_, ok = q.Reserve()
	require.False(t, ok, "a place that is held was given twice")
	leave()
	leave, ok = q.Reserve()
	require.True(t, ok, "a place given back was not free")
	leave()

	q.Requeue(j.ID)
	require.Equal(t, most, q.Depth())
	_, ok = q.Reserve()
	require.False(t, ok, "a job put back for the next worker was not counted")
}

// What comes past the bound is answered before its genome is looked for
// and leaves nothing on the record. A submission refused for what it says
// takes no place.
func TestHTTPAPI_PostJobs_PastTheBoundIs429(t *testing.T) {
	t.Parallel()
	fx := newTestFixture(t, "")
	fx.queue.SetMaxWaiting(2)
	absent := fx.goodSubmit()
	absent.Genome = map[string]string{"bundle": "absent.genome", "key_file": "absent.key"}
	for range 3 {
		resp, body := fx.post(t, absent.marshal(t))
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s", body)
	}
	for range 2 {
		resp, body := fx.post(t, fx.goodSubmit().marshal(t))
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "%s", body)
	}
	resp, body := fx.post(t, fx.goodSubmit().marshal(t))
	refusedAsFull(t, resp, body)
	resp, body = fx.post(t, absent.marshal(t))
	refusedAsFull(t, resp, body)
	require.Len(t, audittest.Events(t, fx.audit.chain), 2, "a submission past the bound is on the record")
	require.Equal(t, 2, fx.queue.Held())

	_, err := fx.queue.Next(t.Context())
	require.NoError(t, err)
	resp, body = fx.post(t, fx.goodSubmit().marshal(t))
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "%s", body)
}

// A job accepted before a restart is admitted again whatever the bound,
// and counts to it.
func TestHTTPAPI_AResumedJobIsNotHeldToTheBound(t *testing.T) {
	t.Parallel()
	fx := newTestFixture(t, "")
	fx.queue.SetMaxWaiting(1)
	store := openTestStore(t)
	fx.queue.AttachStore(store, 3, nil)
	request, err := json.Marshal(fx.goodSubmit())
	require.NoError(t, err)
	for i := range 3 {
		require.NoError(t, store.Put(jobstore.Record{ID: fmt.Sprintf("job-%d", i), Request: request, RequestID: fmt.Sprintf("req-%d", i),
			DeadlineSeconds: 30, SubmittedAt: time.Date(2026, 12, 26, 6, 0, i, 0, time.UTC), Status: jobstore.StatusQueued, Attempts: 1}))
	}
	resumed, failed, err := fx.server.ResumeJobs()
	require.NoError(t, err)
	require.Equal(t, [2]int{3, 0}, [2]int{resumed, failed})
	resp, body := fx.post(t, fx.goodSubmit().marshal(t))
	refusedAsFull(t, resp, body)
}
