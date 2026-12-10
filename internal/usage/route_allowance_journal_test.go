package usage

import (
	"testing"

	"github.com/google/uuid"
)

func TestRouteAllowanceJournalSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	o, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	record := RouteAllowanceRecord{RouteAllowance: RouteAllowance{ID: uuid.New(), Bytes: 100}, BootID: "original", Address: "192.0.2.1", Armed: true}
	if err = o.SaveRouteAllowance(record); err != nil {
		t.Fatal(err)
	}
	o, err = OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	records, err := o.RouteAllowances()
	if err != nil || len(records) != 1 || records[0] != record {
		t.Fatalf("wrong recovered records: %+v %v", records, err)
	}
	record.Final = true
	record.Upload, record.Download = 70, 30
	if err = o.SaveRouteAllowance(record); err != nil {
		t.Fatal(err)
	}
	records, err = o.RouteAllowances()
	if err != nil || len(records) != 1 || records[0] != record {
		t.Fatalf("wrong finalized record: %+v %v", records, err)
	}
	if err = o.RemoveRouteAllowance(record.ID); err != nil {
		t.Fatal(err)
	}
}
